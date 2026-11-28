/**
 * NAT rules migration page JavaScript — sync, dry-run, execute, progress.
 */
(function() {
    'use strict';

    const selectAll = document.getElementById('select-all');
    const searchInput = document.getElementById('search-input');
    const interfaceFilter = document.getElementById('interface-filter');
    const statusFilter = document.getElementById('status-filter');
    const disabledFilter = document.getElementById('disabled-filter');
    const visibleCount = document.getElementById('visible-count');
    const btnDryrun = document.getElementById('btn-dryrun');
    const btnMigrate = document.getElementById('btn-migrate');
    const btnSkip = document.getElementById('btn-skip');
    const btnReset = document.getElementById('btn-reset');
    const dryrunPanel = document.getElementById('dryrun-panel');
    const dryrunResults = document.getElementById('dryrun-results');
    const btnDryrunExecute = document.getElementById('btn-dryrun-execute');
    const btnDryrunClose = document.getElementById('btn-dryrun-close');
    const progressPanel = document.getElementById('progress-panel');
    const progressBar = document.getElementById('progress-bar');
    const progressInfo = document.getElementById('progress-info');
    const modal = document.getElementById('migrate-modal');
    const modalCount = document.getElementById('modal-count');
    const modalCancel = document.getElementById('modal-cancel');
    const modalConfirm = document.getElementById('modal-confirm');
    const origDestSelect = document.getElementById('orig-dest-select');
    const btnFetchInterfaces = document.getElementById('btn-fetch-interfaces');

    // --- Fetch Sophos interfaces for Original Destination dropdown ---
    let sophosInterfaces = [];

    if (btnFetchInterfaces) {
        btnFetchInterfaces.addEventListener('click', async function() {
            btnFetchInterfaces.disabled = true;
            btnFetchInterfaces.textContent = 'Fetching...';

            try {
                const resp = await fetch('/migrate/nat-rules/sophos-interfaces', {
                    method: 'POST',
                    headers: {'Content-Type': 'application/json'},
                });
                const data = await resp.json();
                if (data.success) {
                    sophosInterfaces = data.interfaces;
                    populateOrigDestDropdown();
                    populatePublicIpSelects();
                    showToast(`Loaded ${sophosInterfaces.length} interfaces from Sophos`, 'success');
                } else {
                    showToast(data.message || 'Failed to fetch interfaces', 'error');
                }
            } catch (e) {
                showToast('Network error fetching from Sophos', 'error');
            }

            btnFetchInterfaces.disabled = false;
            btnFetchInterfaces.textContent = 'Fetch from Sophos';
        });
    }

    function populateOrigDestDropdown() {
        if (!origDestSelect) return;
        const currentVal = origDestSelect.value;
        origDestSelect.innerHTML = '<option value="">(per rule)</option>';

        for (const iface of sophosInterfaces) {
            const zoneSuffix = iface.zone ? ` (${iface.zone})` : '';
            if (iface.ip) {
                const opt = document.createElement('option');
                opt.value = '#' + iface.name;
                opt.textContent = `#${iface.name} - ${iface.ip}${zoneSuffix}`;
                origDestSelect.appendChild(opt);
            }
            for (const alias of (iface.alias_ips || [])) {
                const opt = document.createElement('option');
                opt.value = '#' + alias.name;
                opt.textContent = `#${alias.name} - ${alias.ip}${zoneSuffix}`;
                origDestSelect.appendChild(opt);
            }
        }

        if (currentVal) origDestSelect.value = currentVal;
    }

    function getSelectedOrigDest() {
        return origDestSelect ? origDestSelect.value : '';
    }

    // --- Public IP mapping (NAT destination IP -> Sophos interface/alias) ---
    const publicIpRows = document.querySelectorAll('.public-ip-row');
    const publicIpSummary = document.getElementById('public-ip-summary');
    const publicIpToggle = document.getElementById('public-ip-toggle');

    if (publicIpToggle) {
        publicIpToggle.addEventListener('click', function() {
            const collapsed = document.getElementById('public-ip-section').classList.toggle('collapsed');
            document.getElementById('public-ip-toggle-icon').textContent = collapsed ? '▶' : '▼';
        });
    }

    function sophosRefsByIp() {
        const refs = {};
        for (const iface of sophosInterfaces) {
            if (iface.ip) refs[iface.ip] = '#' + iface.name;
            for (const alias of (iface.alias_ips || [])) {
                if (alias.ip) refs[alias.ip] = '#' + alias.name;
            }
        }
        return refs;
    }

    function updatePublicIpStatus() {
        const auto = sophosRefsByIp();
        let ok = 0;
        publicIpRows.forEach(row => {
            const status = row.querySelector('.public-ip-status');
            const saved = row.dataset.saved;
            if (saved) {
                status.className = 'public-ip-status ip-map-mapped';
                status.textContent = 'mapped';
                ok++;
            } else if (auto[row.dataset.ip]) {
                status.className = 'public-ip-status ip-map-auto';
                status.textContent = 'automatic: ' + auto[row.dataset.ip];
                ok++;
            } else {
                status.className = 'public-ip-status ip-map-unmapped';
                status.textContent = sophosInterfaces.length ? 'not mapped'
                    : 'not mapped (Fetch from Sophos to check)';
            }
        });
        if (publicIpSummary) {
            publicIpSummary.textContent = '— ' + ok + ' of ' + publicIpRows.length + ' mapped';
            publicIpSummary.className = 'public-ip-summary ' +
                (ok === publicIpRows.length ? 'ip-map-mapped' : 'ip-map-unmapped');
        }
    }

    function populatePublicIpSelects() {
        publicIpRows.forEach(row => {
            const select = row.querySelector('.public-ip-select');
            const saved = row.dataset.saved;
            select.innerHTML = '<option value="">(not mapped)</option>';
            let found = false;
            for (const iface of sophosInterfaces) {
                const zoneSuffix = iface.zone ? ' (' + iface.zone + ')' : '';
                const entries = [];
                if (iface.ip) entries.push({ref: '#' + iface.name, ip: iface.ip});
                for (const alias of (iface.alias_ips || [])) {
                    entries.push({ref: '#' + alias.name, ip: alias.ip});
                }
                for (const e of entries) {
                    const opt = document.createElement('option');
                    opt.value = e.ref;
                    opt.textContent = e.ref + ' - ' + e.ip + zoneSuffix;
                    if (e.ref === saved) { opt.selected = true; found = true; }
                    select.appendChild(opt);
                }
            }
            if (saved && !found) {
                // Saved object no longer on Sophos (or not an interface) — keep it visible
                const opt = document.createElement('option');
                opt.value = saved;
                opt.textContent = saved + ' (not found on Sophos)';
                opt.selected = true;
                select.appendChild(opt);
            }
        });
        updatePublicIpStatus();
    }

    publicIpRows.forEach(row => {
        const select = row.querySelector('.public-ip-select');
        select.addEventListener('change', async function() {
            const value = select.value;
            select.disabled = true;
            try {
                const resp = await fetch('/migrate/nat-rules/public-ip-mappings', {
                    method: 'POST',
                    headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({public_ip: row.dataset.ip, sophos_object: value}),
                });
                const data = await resp.json();
                if (data.success) {
                    row.dataset.saved = value;
                    showToast(value ? row.dataset.ip + ' → ' + value
                                    : 'Mapping for ' + row.dataset.ip + ' removed', 'success');
                } else {
                    showToast(data.message || 'Saving mapping failed', 'error');
                    select.value = row.dataset.saved;
                }
            } catch (e) {
                showToast('Network error saving mapping', 'error');
                select.value = row.dataset.saved;
            }
            select.disabled = false;
            updatePublicIpStatus();
        });
    });
    updatePublicIpStatus();

    // --- Table filters & search ---
    if (!selectAll) return;

    const rows = document.querySelectorAll('.migrate-row');
    let lastDryrunIds = [];

    function populateFilters() {
        const interfaces = new Set();
        const statuses = new Set();
        rows.forEach(row => {
            const i = row.dataset.interface;
            const s = row.dataset.status;
            if (i) interfaces.add(i);
            if (s) statuses.add(s);
        });
        interfaces.forEach(i => {
            const opt = document.createElement('option');
            opt.value = i;
            opt.textContent = i;
            interfaceFilter.appendChild(opt);
        });
        statuses.forEach(s => {
            const opt = document.createElement('option');
            opt.value = s;
            opt.textContent = s;
            statusFilter.appendChild(opt);
        });
    }
    populateFilters();

    function applyFilters() {
        const search = searchInput.value.toLowerCase();
        const ifVal = interfaceFilter.value;
        const statusVal = statusFilter.value;
        const disVal = disabledFilter.value;
        let count = 0;

        rows.forEach(row => {
            const matchSearch = !search || row.dataset.search.toLowerCase().includes(search);
            const matchIf = !ifVal || row.dataset.interface === ifVal;
            const matchStatus = !statusVal || row.dataset.status === statusVal;
            let matchDisabled = true;
            if (disVal === 'enabled') matchDisabled = row.dataset.disabled === '0';
            else if (disVal === 'disabled') matchDisabled = row.dataset.disabled !== '0';
            const visible = matchSearch && matchIf && matchStatus && matchDisabled;
            row.style.display = visible ? '' : 'none';
            if (visible) count++;
        });
        visibleCount.textContent = count;
        updateSelectAllState();
    }

    searchInput.addEventListener('input', applyFilters);
    interfaceFilter.addEventListener('change', applyFilters);
    statusFilter.addEventListener('change', applyFilters);
    disabledFilter.addEventListener('change', applyFilters);

    // --- Checkbox management with shift+click range selection ---
    let lastCheckedIndex = null;

    selectAll.addEventListener('change', function() {
        const checked = this.checked;
        rows.forEach(row => {
            if (row.style.display !== 'none') {
                row.querySelector('.rule-checkbox').checked = checked;
            }
        });
        lastCheckedIndex = null;
    });

    const tableBody = document.querySelector('#nat-rules-table tbody');
    if (tableBody) {
        tableBody.addEventListener('click', function(e) {
            if (!e.target.classList.contains('rule-checkbox')) return;

            const allCheckboxes = Array.from(document.querySelectorAll('.rule-checkbox'));
            const currentIndex = allCheckboxes.indexOf(e.target);

            if (e.shiftKey && lastCheckedIndex !== null && currentIndex !== lastCheckedIndex) {
                const start = Math.min(lastCheckedIndex, currentIndex);
                const end = Math.max(lastCheckedIndex, currentIndex);
                const checked = e.target.checked;
                for (let i = start; i <= end; i++) {
                    const row = allCheckboxes[i].closest('.migrate-row');
                    if (row && row.style.display !== 'none') {
                        allCheckboxes[i].checked = checked;
                    }
                }
            }

            lastCheckedIndex = currentIndex;
            updateSelectAllState();
        });
    }

    function updateSelectAllState() {
        const visible = getVisibleCheckboxes();
        const checked = visible.filter(cb => cb.checked);
        selectAll.checked = visible.length > 0 && checked.length === visible.length;
        selectAll.indeterminate = checked.length > 0 && checked.length < visible.length;
    }

    function getVisibleCheckboxes() {
        return Array.from(rows)
            .filter(r => r.style.display !== 'none')
            .map(r => r.querySelector('.rule-checkbox'));
    }

    function getSelectedIds() {
        return Array.from(document.querySelectorAll('.rule-checkbox:checked'))
            .map(cb => parseInt(cb.value));
    }

    // --- Sorting ---
    document.querySelectorAll('.sortable').forEach(th => {
        th.addEventListener('click', function() {
            const col = this.dataset.col;
            const tbody = document.querySelector('#nat-rules-table tbody');
            const rowsArr = Array.from(rows);
            const asc = !this.classList.contains('sort-asc');

            document.querySelectorAll('.sortable').forEach(h => {
                h.classList.remove('sort-asc', 'sort-desc');
            });
            this.classList.add(asc ? 'sort-asc' : 'sort-desc');

            rowsArr.sort((a, b) => {
                let va, vb;
                if (col === 'status') {
                    va = a.dataset.status;
                    vb = b.dataset.status;
                } else {
                    const colIdx = getColIndex(col);
                    va = a.children[colIdx]?.textContent?.trim() || '';
                    vb = b.children[colIdx]?.textContent?.trim() || '';
                }
                const cmp = va.localeCompare(vb, undefined, {numeric: true});
                return asc ? cmp : -cmp;
            });

            rowsArr.forEach(row => tbody.appendChild(row));
        });
    });

    function getColIndex(col) {
        const headers = document.querySelectorAll('#nat-rules-table thead th');
        for (let i = 0; i < headers.length; i++) {
            if (headers[i].dataset.col === col) return i;
        }
        return 1;
    }

    // --- Dry Run ---
    btnDryrun.addEventListener('click', async function() {
        const ids = getSelectedIds();
        if (ids.length === 0) {
            showToast('Select at least one rule', 'warning');
            return;
        }
        btnDryrun.disabled = true;
        btnDryrun.textContent = 'Planning...';
        dryrunPanel.style.display = 'none';

        try {
            const resp = await fetch('/migrate/nat-rules/plan', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({rule_ids: ids, orig_dest: getSelectedOrigDest()}),
            });
            const data = await resp.json();
            if (data.success) {
                lastDryrunIds = ids;
                renderDryrunResults(data.plans);
                dryrunPanel.style.display = 'block';
                showToast('Dry run complete', 'success');
            } else {
                showToast(data.message || 'Dry run failed', 'error');
            }
        } catch (e) {
            showToast('Network error during dry run', 'error');
        }

        btnDryrun.disabled = false;
        btnDryrun.textContent = 'Dry Run';
    });

    // Collect all missing services and hosts across plans for bulk create
    let allMissingServices = [];
    let allMissingHosts = [];

    function renderDryrunResults(plans) {
        allMissingServices = [];
        allMissingHosts = [];
        let html = '';

        // Collect unique missing services and hosts across all plans (with all rule_ids for tracking)
        const seenServices = new Set();
        const seenHosts = new Set();
        for (const plan of plans) {
            const msList = plan.rule_params?._missing_services || [];
            for (const ms of msList) {
                if (ms.proposed) {
                    for (const svc of ms.proposed) {
                        if (!seenServices.has(svc.name)) {
                            seenServices.add(svc.name);
                            svc.rule_ids = [plan.rule_id];
                            allMissingServices.push(svc);
                        } else {
                            const existing = allMissingServices.find(s => s.name === svc.name);
                            if (existing && !existing.rule_ids.includes(plan.rule_id)) {
                                existing.rule_ids.push(plan.rule_id);
                            }
                        }
                    }
                }
            }
            const mhList = plan.rule_params?._missing_hosts || [];
            for (const mh of mhList) {
                if (mh.name && !seenHosts.has(mh.name)) {
                    seenHosts.add(mh.name);
                    mh.rule_ids = [plan.rule_id];
                    allMissingHosts.push(mh);
                } else {
                    const existing = allMissingHosts.find(h => h.name === mh.name);
                    if (existing && !existing.rule_ids.includes(plan.rule_id)) {
                        existing.rule_ids.push(plan.rule_id);
                    }
                }
            }
        }

        // Bulk create buttons
        if (allMissingServices.length > 0 || allMissingHosts.length > 0) {
            html += `<div class="dryrun-bulk-actions">`;
            if (allMissingServices.length > 0) {
                html += `<button class="btn btn-small btn-warning" id="btn-create-all-services">Create All Missing Services (${allMissingServices.length})</button> `;
            }
            if (allMissingHosts.length > 0) {
                html += `<button class="btn btn-small btn-warning" id="btn-create-all-hosts">Create All Missing Hosts (${allMissingHosts.length})</button>`;
            }
            html += `</div>`;
        }

        for (const plan of plans) {
            const actionClass = plan.action === 'create' ? 'dryrun-create' :
                                plan.action === 'update' ? 'dryrun-update' :
                                plan.action === 'exists' ? 'dryrun-exists' : 'dryrun-skip';

            const levels = new Set();
            if (plan.warnings && plan.warnings.length > 0) {
                for (const w of plan.warnings) {
                    const level = (typeof w === 'object' && w.level) ? w.level : 'orange';
                    levels.add(level);
                }
            }
            const severityAttr = levels.size > 0 ? [...levels].join(' ') : 'none';
            const severity = levels.has('red') ? 'red' : levels.has('orange') ? 'orange' : 'green';

            html += `<div class="dryrun-item dryrun-collapsed dryrun-severity-${severity} ${actionClass}" data-severity="${severityAttr}" data-rule-id="${plan.rule_id}">`;
            html += `<div class="dryrun-item-header dryrun-toggle">`;
            html += `<span class="dryrun-expand-icon">&#9654;</span>`;
            html += `<strong>${escapeHtml(plan.rule_name || plan.pf_description || '(unnamed)')}</strong>`;
            html += `<span class="dryrun-action">${escapeHtml(plan.action)}</span>`;
            html += `<span class="dryrun-reason-short">${escapeHtml(plan.reason)}</span>`;
            html += `<button class="btn btn-small btn-warning btn-dryrun-skip" data-id="${plan.rule_id}" title="Skip this rule">Skip</button>`;
            html += `</div>`;
            html += `<div class="dryrun-details">`;
            html += `<div class="dryrun-reason">${escapeHtml(plan.reason)}</div>`;

            if (plan.rule_params && (plan.action === 'create' || plan.action === 'update')) {
                const p = plan.rule_params;
                html += '<div class="planned-objects">';
                html += `<div class="planned-object"><span class="object-type">Status</span><span class="object-name">${escapeHtml(p.status || '')}</span></div>`;
                html += `<div class="planned-object"><span class="object-type">Original Dest</span><span class="object-name">${escapeHtml(p.original_destination || '')}</span></div>`;
                html += `<div class="planned-object"><span class="object-type">Translated Dest</span><span class="object-name">${escapeHtml(p.translated_destination || '')}</span></div>`;

                const msList = p._missing_services || [];
                const origMs = msList.find(m => m.type === 'original_service');
                if (origMs) {
                    const proposed = (origMs.proposed || []).map(s => ({...s, rule_ids: [plan.rule_id]}));
                    const names = proposed.map(s => s.name).join(', ');
                    const dataAttr = escapeHtml(JSON.stringify(proposed));
                    html += `<div class="planned-object dryrun-missing-service">`;
                    html += `<span class="object-type">Original Svc</span>`;
                    html += `<span class="object-name">Missing: ${escapeHtml(origMs.protocol)}/${escapeHtml(origMs.port)} -> will create: ${escapeHtml(names)}</span>`;
                    html += ` <button class="btn btn-small btn-warning btn-create-service" data-services='${dataAttr}'>Create</button>`;
                    html += `</div>`;
                } else {
                    html += `<div class="planned-object"><span class="object-type">Original Svc</span><span class="object-name">${escapeHtml(p.original_service || '(none)')}</span></div>`;
                }

                const transMs = msList.find(m => m.type === 'translated_service');
                if (transMs) {
                    const proposed = (transMs.proposed || []).map(s => ({...s, rule_ids: [plan.rule_id]}));
                    const names = proposed.map(s => s.name).join(', ');
                    const dataAttr = escapeHtml(JSON.stringify(proposed));
                    html += `<div class="planned-object dryrun-missing-service">`;
                    html += `<span class="object-type">Translated Svc</span>`;
                    html += `<span class="object-name">Missing: ${escapeHtml(transMs.protocol)}/${escapeHtml(transMs.port)} -> will create: ${escapeHtml(names)}</span>`;
                    html += ` <button class="btn btn-small btn-warning btn-create-service" data-services='${dataAttr}'>Create</button>`;
                    html += `</div>`;
                } else {
                    html += `<div class="planned-object"><span class="object-type">Translated Svc</span><span class="object-name">${escapeHtml(p.translated_service || 'Original')}</span></div>`;
                }

                const mhList = p._missing_hosts || [];
                for (const mh of mhList) {
                    const dataAttr = escapeHtml(JSON.stringify([mh]));
                    html += `<div class="planned-object dryrun-missing-service">`;
                    html += `<span class="object-type">Missing Host</span>`;
                    html += `<span class="object-name">${escapeHtml(mh.name)} (${escapeHtml(mh.ip)})</span>`;
                    html += ` <button class="btn btn-small btn-warning btn-create-host" data-hosts='${dataAttr}'>Create</button>`;
                    html += `</div>`;
                }

                if (p.position) {
                    let posText = p.position;
                    if (p.after_rule_name) posText += ': ' + p.after_rule_name;
                    html += `<div class="planned-object"><span class="object-type">Position</span><span class="object-name">${escapeHtml(posText)}</span></div>`;
                }
                html += '</div>';
            }

            if (plan.warnings && plan.warnings.length > 0) {
                html += '<div class="dryrun-warnings">';
                for (const w of plan.warnings) {
                    const level = (typeof w === 'object' && w.level) ? w.level : 'orange';
                    const text = (typeof w === 'object' && w.text) ? w.text : w;
                    html += `<div class="dryrun-warning dryrun-warning-${level}">${escapeHtml(text)}</div>`;
                }
                html += '</div>';
            }

            html += '</div></div>';
        }
        dryrunResults.innerHTML = html;

        // Update warning severity counts
        const items = dryrunResults.querySelectorAll('.dryrun-item');
        const counts = {red: 0, orange: 0, green: 0, none: 0};
        items.forEach(item => {
            const sevs = (item.dataset.severity || 'none').split(' ');
            for (const s of sevs) {
                if (counts[s] !== undefined) counts[s]++;
            }
        });
        const countRed = document.getElementById('dryrun-count-red');
        const countOrange = document.getElementById('dryrun-count-orange');
        const countGreen = document.getElementById('dryrun-count-green');
        if (countRed) countRed.textContent = counts.red;
        if (countOrange) countOrange.textContent = counts.orange;
        if (countGreen) countGreen.textContent = counts.green;

        // Attach bulk create handlers
        const btnCreateAllSvc = document.getElementById('btn-create-all-services');
        if (btnCreateAllSvc) {
            btnCreateAllSvc.addEventListener('click', function() {
                createServicesOnSophos(allMissingServices, this);
            });
        }
        const btnCreateAllHosts = document.getElementById('btn-create-all-hosts');
        if (btnCreateAllHosts) {
            btnCreateAllHosts.addEventListener('click', function() {
                createHostsOnSophos(allMissingHosts, this);
            });
        }
    }

    // --- Dry-run warning severity filter ---
    const dryrunFilterBtns = document.querySelectorAll('.dryrun-filter-btn');
    dryrunFilterBtns.forEach(btn => {
        btn.addEventListener('click', function() {
            const filter = this.dataset.filter;
            if (filter === 'all') {
                dryrunFilterBtns.forEach(b => b.classList.remove('active'));
                this.classList.add('active');
            } else {
                dryrunFilterBtns.forEach(b => { if (b.dataset.filter === 'all') b.classList.remove('active'); });
                this.classList.toggle('active');
                const anyActive = [...dryrunFilterBtns].some(b => b.classList.contains('active'));
                if (!anyActive) {
                    dryrunFilterBtns.forEach(b => { if (b.dataset.filter === 'all') b.classList.add('active'); });
                }
            }
            applyDryrunFilter();
        });
    });

    function applyDryrunFilter() {
        const activeFilters = [...dryrunFilterBtns]
            .filter(b => b.classList.contains('active'))
            .map(b => b.dataset.filter);
        const showAll = activeFilters.includes('all');
        const items = dryrunResults.querySelectorAll('.dryrun-item');
        items.forEach(item => {
            if (showAll) {
                item.style.display = '';
            } else {
                const sevs = (item.dataset.severity || 'none').split(' ');
                const match = activeFilters.some(f => sevs.includes(f));
                item.style.display = match ? '' : 'none';
            }
        });
    }

    // --- Create missing services on Sophos ---
    async function createServicesOnSophos(services, btn) {
        if (!services || services.length === 0) return;
        const origText = btn.textContent;
        btn.disabled = true;
        btn.textContent = 'Creating...';

        try {
            const resp = await fetch('/migrate/nat-rules/create-services', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({services: services}),
            });

            const reader = resp.body.getReader();
            const decoder = new TextDecoder();
            let buffer = '';

            while (true) {
                const {done, value} = await reader.read();
                if (done) break;
                buffer += decoder.decode(value, {stream: true});
                const lines = buffer.split('\n');
                buffer = lines.pop();
                for (const line of lines) {
                    if (!line.startsWith('data: ')) continue;
                    const event = JSON.parse(line.slice(6));
                    if (event.type === 'progress' && event.success !== undefined) {
                        btn.textContent = `Creating ${event.index + 1}/${event.total}...`;
                    } else if (event.type === 'done') {
                        showToast(`Created ${event.created} service(s)${event.failed > 0 ? `, ${event.failed} failed` : ''}`, event.failed > 0 ? 'warning' : 'success');
                        btn.textContent = '\u2713 Created';
                        btn.classList.remove('btn-warning');
                        btn.classList.add('btn-secondary');
                        if (lastDryrunIds.length > 0) {
                            showToast('Re-running dry run to update results...', 'info');
                            btnDryrun.click();
                        }
                    }
                }
            }
        } catch (e) {
            showToast('Network error creating services', 'error');
            btn.disabled = false;
            btn.textContent = origText;
        }
    }

    // --- Create missing hosts on Sophos ---
    async function createHostsOnSophos(hosts, btn) {
        if (!hosts || hosts.length === 0) return;
        const origText = btn.textContent;
        btn.disabled = true;
        btn.textContent = 'Creating...';

        try {
            const resp = await fetch('/migrate/nat-rules/create-hosts', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({hosts: hosts}),
            });

            const reader = resp.body.getReader();
            const decoder = new TextDecoder();
            let buffer = '';

            while (true) {
                const {done, value} = await reader.read();
                if (done) break;
                buffer += decoder.decode(value, {stream: true});
                const lines = buffer.split('\n');
                buffer = lines.pop();
                for (const line of lines) {
                    if (!line.startsWith('data: ')) continue;
                    const event = JSON.parse(line.slice(6));
                    if (event.type === 'progress' && event.success !== undefined) {
                        btn.textContent = `Creating ${event.index + 1}/${event.total}...`;
                    } else if (event.type === 'done') {
                        showToast(`Created ${event.created} host(s)${event.failed > 0 ? `, ${event.failed} failed` : ''}`, event.failed > 0 ? 'warning' : 'success');
                        btn.textContent = '\u2713 Created';
                        btn.classList.remove('btn-warning');
                        btn.classList.add('btn-secondary');
                        if (lastDryrunIds.length > 0) {
                            showToast('Re-running dry run to update results...', 'info');
                            btnDryrun.click();
                        }
                    }
                }
            }
        } catch (e) {
            showToast('Network error creating hosts', 'error');
            btn.disabled = false;
            btn.textContent = origText;
        }
    }

    // Delegated click handlers on dryrun-results (registered once)
    dryrunResults.addEventListener('click', function(e) {
        // Toggle expand/collapse
        const toggle = e.target.closest('.dryrun-toggle');
        if (toggle && !e.target.closest('.btn-dryrun-skip')) {
            const item = toggle.closest('.dryrun-item');
            if (item) item.classList.toggle('dryrun-collapsed');
            return;
        }
        // Per-rule create service button
        const svcBtn = e.target.closest('.btn-create-service');
        if (svcBtn) {
            try {
                const services = JSON.parse(svcBtn.dataset.services);
                createServicesOnSophos(services, svcBtn);
            } catch (err) {
                showToast('Invalid service data', 'error');
            }
            return;
        }
        // Per-rule create host button
        const hostBtn = e.target.closest('.btn-create-host');
        if (hostBtn) {
            try {
                const hosts = JSON.parse(hostBtn.dataset.hosts);
                createHostsOnSophos(hosts, hostBtn);
            } catch (err) {
                showToast('Invalid host data', 'error');
            }
        }
    });

    // Skip button per item (registered once)
    dryrunResults.addEventListener('click', async function(e) {
        const btn = e.target.closest('.btn-dryrun-skip');
        if (!btn) return;
        e.stopPropagation();
        const ruleId = parseInt(btn.dataset.id);
        btn.disabled = true;
        btn.textContent = 'Skipping...';

        try {
            const resp = await fetch('/migrate/nat-rules/skip', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({rule_ids: [ruleId]}),
            });
            const data = await resp.json();
            if (data.success) {
                lastDryrunIds = lastDryrunIds.filter(id => id !== ruleId);
                const item = btn.closest('.dryrun-item');
                if (item) item.remove();
                updateRowStatus(ruleId, 'skipped');
                showToast('NAT rule skipped', 'success');
            } else {
                showToast(data.message || 'Skip failed', 'error');
                btn.disabled = false;
                btn.textContent = 'Skip';
            }
        } catch (err) {
            showToast('Network error', 'error');
            btn.disabled = false;
            btn.textContent = 'Skip';
        }
    });

    btnDryrunClose.addEventListener('click', function() {
        dryrunPanel.style.display = 'none';
        lastDryrunIds = [];
        allMissingServices = [];
        allMissingHosts = [];
    });

    btnDryrunExecute.addEventListener('click', function() {
        const currentIds = getSelectedIds();
        const ids = currentIds.length > 0 ? currentIds : lastDryrunIds;
        if (ids.length > 0) {
            executeMigration(ids);
        }
    });

    // --- Migrate ---
    btnMigrate.addEventListener('click', function() {
        const ids = getSelectedIds();
        if (ids.length === 0) {
            showToast('Select at least one rule', 'warning');
            return;
        }
        modalCount.textContent = `${ids.length} NAT rule(s) will be migrated to Sophos.`;
        modal.style.display = 'flex';
    });

    modalCancel.addEventListener('click', function() {
        modal.style.display = 'none';
    });

    modalConfirm.addEventListener('click', function() {
        modal.style.display = 'none';
        const ids = getSelectedIds();
        executeMigration(ids);
    });

    async function executeMigration(ids) {
        btnMigrate.disabled = true;
        btnDryrun.disabled = true;
        btnSkip.disabled = true;
        progressPanel.style.display = 'block';
        dryrunPanel.style.display = 'none';
        progressBar.style.width = '0%';
        progressInfo.textContent = 'Fetching Sophos data...';

        try {
            const resp = await fetch('/migrate/nat-rules/execute', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({rule_ids: ids, orig_dest: getSelectedOrigDest()}),
            });

            const reader = resp.body.getReader();
            const decoder = new TextDecoder();
            let buffer = '';

            while (true) {
                const {done, value} = await reader.read();
                if (done) break;
                buffer += decoder.decode(value, {stream: true});
                const lines = buffer.split('\n');
                buffer = lines.pop();
                for (const line of lines) {
                    if (!line.startsWith('data: ')) continue;
                    const event = JSON.parse(line.slice(6));
                    if (event.type === 'phase') {
                        progressInfo.textContent = event.message;
                    } else if (event.type === 'progress' && event.success !== undefined) {
                        const pct = ((event.index + 1) / event.total) * 100;
                        progressBar.style.width = pct + '%';
                        progressInfo.textContent = `Migrating ${event.index + 1} of ${event.total}...`;
                        updateRowStatus(event.item_id, event.status);
                        // Reason of a failed or refused item (at most a few toasts at once)
                        if (event.success === false && event.error &&
                                document.querySelectorAll(".toast").length < 3) {
                            showToast(`${event.item_name}: ${event.error}`, 'error', 10000);
                        }
                    } else if (event.type === 'done') {
                        progressBar.style.width = '100%';
                        progressInfo.textContent = `Done: ${event.migrated} migrated, ${event.failed} failed`;
                        if (event.failed > 0) {
                            showToast(`Migration completed with ${event.failed} error(s)`, 'warning');
                        } else {
                            showToast(`Successfully migrated ${event.migrated} NAT rule(s)`, 'success');
                        }
                    } else if (event.type === 'error') {
                        showToast(event.message || 'Migration failed', 'error');
                        progressInfo.textContent = 'Migration failed';
                    }
                }
            }
        } catch (e) {
            showToast('Network error during migration', 'error');
            progressInfo.textContent = 'Network error';
        }

        btnMigrate.disabled = false;
        btnDryrun.disabled = false;
        btnSkip.disabled = false;
    }

    // --- Skip ---
    btnSkip.addEventListener('click', async function() {
        const ids = getSelectedIds();
        if (ids.length === 0) {
            showToast('Select at least one rule', 'warning');
            return;
        }
        if (!confirm(`Mark ${ids.length} NAT rule(s) as skipped?`)) return;

        btnSkip.disabled = true;
        btnSkip.textContent = 'Updating...';

        try {
            const resp = await fetch('/migrate/nat-rules/skip', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({rule_ids: ids}),
            });
            const data = await resp.json();
            if (data.success) {
                ids.forEach(id => updateRowStatus(id, 'skipped'));
                showToast(`${data.updated} rule(s) marked as skipped`, 'success');
            } else {
                showToast(data.message || 'Failed to skip', 'error');
            }
        } catch (e) {
            showToast('Network error', 'error');
        }

        btnSkip.disabled = false;
        btnSkip.textContent = 'Skip Selected';
    });

    // --- Reset to Pending ---
    btnReset.addEventListener('click', async function() {
        const ids = getSelectedIds();
        if (ids.length === 0) {
            showToast('Select at least one rule', 'warning');
            return;
        }
        if (!confirm(`Reset ${ids.length} NAT rule(s) to pending? This does NOT remove the rule from Sophos.`)) return;

        btnReset.disabled = true;
        btnReset.textContent = 'Updating...';

        try {
            const resp = await fetch('/migrate/nat-rules/reset', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({rule_ids: ids}),
            });
            const data = await resp.json();
            if (data.success) {
                ids.forEach(id => updateRowStatus(id, 'pending'));
                showToast(`${data.updated} rule(s) reset to pending`, 'success');
            } else {
                showToast(data.message || 'Failed to reset', 'error');
            }
        } catch (e) {
            showToast('Network error', 'error');
        }

        btnReset.disabled = false;
        btnReset.textContent = 'Reset to Pending';
    });

    // --- Helpers ---
    function updateRowStatus(ruleId, status) {
        const row = document.querySelector(`.migrate-row[data-id="${ruleId}"]`);
        if (!row) return;
        row.dataset.status = status;
        const badge = row.querySelector('.status-badge');
        if (badge) {
            badge.className = `status-badge ${status}`;
            badge.textContent = status;
        }
        const searchParts = row.dataset.search.split(' ');
        searchParts[0] = status;
        row.dataset.search = searchParts.join(' ');
        const cb = row.querySelector('.rule-checkbox');
        if (cb) cb.checked = false;
        // Ensure log button is visible (activity exists after any status change)
        if (!row.querySelector('.btn-log')) {
            const logCell = row.cells[row.cells.length - 1];
            if (logCell) {
                const name = row.dataset.name || `nat_${ruleId}`;
                logCell.innerHTML = `<button class="btn-log btn-sm" data-id="${ruleId}" data-name="${name}" data-category="nat_rules" title="View log">Log</button>`;
            }
        }
    }

    function escapeHtml(str) {
        if (!str) return '';
        const div = document.createElement('div');
        div.textContent = str;
        return div.innerHTML;
    }

    // --- Rollback ---
    const btnRollback = document.getElementById('btn-rollback');
    const rollbackModal = document.getElementById('rollback-modal');
    const rollbackPreview = document.getElementById('rollback-preview');
    const rollbackCascade = document.getElementById('rollback-cascade');
    const rollbackCancel = document.getElementById('rollback-cancel');
    const rollbackConfirm = document.getElementById('rollback-confirm');
    let rollbackItemIds = [];

    function getSelectedMigratedIds() {
        return Array.from(document.querySelectorAll('.rule-checkbox:checked'))
            .filter(cb => {
                const row = cb.closest('.migrate-row');
                return row && ['migrated', 'changed', 'removed'].includes(row.dataset.status);
            })
            .map(cb => parseInt(cb.value));
    }

    async function fetchRollbackPlan(ids, cascade) {
        const resp = await fetch('/migrate/nat-rules/rollback/plan', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({item_ids: ids, cascade: cascade}),
        });
        return await resp.json();
    }

    function renderRollbackPreview(plans) {
        let html = '';
        for (const plan of plans) {
            html += `<div class="rollback-item">`;
            html += `<strong>${escapeHtml(plan.item_name)}</strong>`;
            if (plan.primary_objects.length === 0 && plan.member_objects.length === 0) {
                html += `<div class="rollback-warning">No tracked objects</div>`;
            } else {
                html += '<ul>';
                for (const obj of plan.primary_objects) {
                    html += `<li>${escapeHtml(obj.sophos_name)} <span class="rollback-type">(${obj.sophos_type})</span></li>`;
                }
                for (const obj of plan.member_objects) {
                    html += `<li class="rollback-member">${escapeHtml(obj.sophos_name)} <span class="rollback-type">(${obj.sophos_type})</span></li>`;
                }
                html += '</ul>';
            }
            for (const w of plan.warnings) {
                html += `<div class="rollback-warning">${escapeHtml(w)}</div>`;
            }
            html += '</div>';
        }
        rollbackPreview.innerHTML = html;
    }

    if (btnRollback) {
        btnRollback.addEventListener('click', async function() {
            rollbackItemIds = getSelectedMigratedIds();
            if (rollbackItemIds.length === 0) {
                showToast('Select at least one migrated NAT rule', 'warning');
                return;
            }
            rollbackCascade.checked = false;
            rollbackPreview.innerHTML = '<p>Loading preview...</p>';
            rollbackModal.style.display = 'flex';

            try {
                const data = await fetchRollbackPlan(rollbackItemIds, false);
                if (data.success) {
                    renderRollbackPreview(data.plans);
                } else {
                    rollbackPreview.innerHTML = `<p class="error">${escapeHtml(data.message)}</p>`;
                }
            } catch (e) {
                rollbackPreview.innerHTML = '<p class="error">Failed to load preview</p>';
            }
        });

        rollbackCascade.addEventListener('change', async function() {
            rollbackPreview.innerHTML = '<p>Loading preview...</p>';
            try {
                const data = await fetchRollbackPlan(rollbackItemIds, rollbackCascade.checked);
                if (data.success) renderRollbackPreview(data.plans);
            } catch (e) {
                rollbackPreview.innerHTML = '<p class="error">Failed to load preview</p>';
            }
        });

        rollbackCancel.addEventListener('click', function() {
            rollbackModal.style.display = 'none';
        });

        rollbackConfirm.addEventListener('click', async function() {
            rollbackModal.style.display = 'none';
            await executeRollback(rollbackItemIds, rollbackCascade.checked);
        });
    }

    async function executeRollback(ids, cascade) {
        btnRollback.disabled = true;
        btnMigrate.disabled = true;
        btnDryrun.disabled = true;
        progressPanel.style.display = 'block';
        dryrunPanel.style.display = 'none';
        progressBar.style.width = '0%';
        progressInfo.textContent = 'Preparing rollback...';

        try {
            const resp = await fetch('/migrate/nat-rules/rollback/execute', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({item_ids: ids, cascade: cascade}),
            });

            const reader = resp.body.getReader();
            const decoder = new TextDecoder();
            let buffer = '';

            while (true) {
                const {done, value} = await reader.read();
                if (done) break;
                buffer += decoder.decode(value, {stream: true});

                const lines = buffer.split('\n');
                buffer = lines.pop();

                for (const line of lines) {
                    if (!line.startsWith('data: ')) continue;
                    const event = JSON.parse(line.slice(6));

                    if (event.type === 'phase') {
                        progressInfo.textContent = event.message;
                    } else if (event.type === 'progress' && event.success !== undefined) {
                        const pct = ((event.index + 1) / event.total) * 100;
                        progressBar.style.width = pct + '%';
                        progressInfo.textContent = `Rolling back ${event.index + 1} of ${event.total}...`;
                        if (event.success) {
                            updateRowStatus(event.item_id, 'pending');
                        }
                        if (event.objects_failed && event.objects_failed.length > 0) {
                            for (const f of event.objects_failed) {
                                showToast(`${f.name}: ${f.error}`, 'warning', 8000);
                            }
                        }
                    } else if (event.type === 'done') {
                        progressBar.style.width = '100%';
                        progressInfo.textContent = `Done: ${event.deleted} rolled back, ${event.failed} failed`;
                        if (event.failed > 0) {
                            showToast(`Rollback completed with ${event.failed} error(s)`, 'warning');
                        } else {
                            showToast(`Successfully rolled back ${event.deleted} NAT rule(s)`, 'success');
                        }
                    } else if (event.type === 'error') {
                        showToast(event.message || 'Rollback failed', 'error');
                        progressInfo.textContent = 'Rollback failed';
                    }
                }
            }
        } catch (e) {
            showToast('Network error during rollback', 'error');
            progressInfo.textContent = 'Network error';
        }

        btnRollback.disabled = false;
        btnMigrate.disabled = false;
        btnDryrun.disabled = false;
    }

    // --- Sophos sync: duplicate check with caching ---
    const SYNC_CACHE_KEY = 'fmtool_sophos_natrule_sync';
    const SYNC_MAX_AGE_MS = 60 * 60 * 1000;

    const syncIcon = document.getElementById('sync-icon');
    const syncText = document.getElementById('sync-text');
    const syncTimestamp = document.getElementById('sync-timestamp');
    const btnSyncRefresh = document.getElementById('btn-sync-refresh');

    function setSyncState(state, message, timestamp) {
        if (!syncIcon) return;
        syncIcon.className = 'sync-icon sync-' + state;
        syncText.textContent = message;
        if (timestamp) {
            const date = new Date(timestamp);
            syncTimestamp.textContent = 'Last sync: ' + date.toLocaleString();
        } else {
            syncTimestamp.textContent = '';
        }
    }

    function getCachedSync() {
        try {
            const raw = localStorage.getItem(SYNC_CACHE_KEY);
            if (!raw) return null;
            return JSON.parse(raw);
        } catch (e) {
            return null;
        }
    }

    function saveSyncCache(duplicates) {
        const data = {
            timestamp: Date.now(),
            duplicates: duplicates,
        };
        localStorage.setItem(SYNC_CACHE_KEY, JSON.stringify(data));
        return data;
    }

    function applyCachedDuplicates(duplicates) {
        if (!duplicates || duplicates.length === 0) return;
        duplicates.forEach(dup => {
            updateRowStatus(dup.rule_id, 'migrated');
        });
    }

    async function runSync(force) {
        if (!window.SOPHOS_CONFIGURED) return;

        if (!force) {
            const cached = getCachedSync();
            if (cached && (Date.now() - cached.timestamp) < SYNC_MAX_AGE_MS) {
                applyCachedDuplicates(cached.duplicates);
                const count = cached.duplicates.length;
                setSyncState('done',
                    count > 0 ? `Synced \u2014 ${count} NAT rule(s) already on Sophos` : 'Synced \u2014 no duplicates found',
                    cached.timestamp);
                return;
            }
        }

        setSyncState('checking', 'Checking Sophos for existing NAT rules...', null);
        if (btnSyncRefresh) btnSyncRefresh.disabled = true;

        try {
            const resp = await fetch('/migrate/nat-rules/check-duplicates', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
            });
            const data = await resp.json();

            if (data.success) {
                const cache = saveSyncCache(data.duplicates);
                applyCachedDuplicates(data.duplicates);
                const count = data.duplicates.length;
                setSyncState('done',
                    count > 0 ? `Synced \u2014 ${count} NAT rule(s) already on Sophos` : 'Synced \u2014 no duplicates found',
                    cache.timestamp);
                if (count > 0) {
                    showToast(`${count} NAT rule(s) already exist on Sophos`, 'info');
                }
            } else {
                setSyncState('failed', `Sync failed: ${data.message || 'Unknown error'}`, null);
                showToast('Sophos sync failed', 'error');
            }
        } catch (e) {
            setSyncState('failed', 'Sync failed: could not reach server', null);
        }

        if (btnSyncRefresh) btnSyncRefresh.disabled = false;
    }

    if (btnSyncRefresh) {
        btnSyncRefresh.addEventListener('click', function() {
            runSync(true);
        });
    }

    // Auto-sync on page load
    runSync(false);
})();
