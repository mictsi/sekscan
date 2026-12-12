(() => {
  'use strict';
  const $ = id => document.getElementById(id);
  const views = [...document.querySelectorAll('[data-view]')];
  let revision = '', data, defaults, editing, timer, dirty = false, saving = false;
  let scopeChosen = false;
  const labels = {
    sbomqs: 'SBOM quality', shellcheck: 'ShellCheck', osv_scanner: 'OSV-Scanner',
    kics: 'KICS', hadolint: 'Hadolint', zizmor: 'Zizmor', govulncheck: 'Govulncheck',
    gosec: 'Gosec', vulnerabilities: 'Vulnerabilities', licenses: 'Licenses',
    secrets: 'Secrets', misconfigurations: 'Misconfigurations',
    trivy_vulnerabilities: 'Trivy vulnerabilities', gitleaks: 'Gitleaks', actionlint: 'Actionlint'
  };
  function element(tag, text, cls) {
    const node = document.createElement(tag);
    node.textContent = text;
    if (cls) node.className = cls;
    return node;
  }
  function notice(text, error = false) {
    $('notice').className = error ? 'notice error' : 'notice';
    $('notice').hidden = !text;
    $('notice').textContent = text;
    if (text) $('notice').focus();
  }
  async function api(action, fields = {}) {
    const res = await fetch('/api/settings', {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({action, revision, ...fields})
    });
    if (!res.ok) throw new Error(await res.text());
    return res.json();
  }
  const format = obj => JSON.stringify(obj, null, 2) + '\n';
  const canLeave = () => !saving && (!dirty || confirm('Discard unsaved edits?'));
  function view(name) {
    for (const button of views) {
      const current = name === button.dataset.view;
      button.setAttribute('aria-pressed', String(current));
      $(button.dataset.view).hidden = !current;
    }
  }
  function configureLogin() {
    const grouped = ['env', 'auto'].includes($('auth').value);
    $('group').hidden = $('env-help').hidden = $('credentials').disabled = !grouped;
    const group = $('credentials').value.trim();
    const prefix = 'SEKSCAN_REGISTRY_' + (group ? group + '_' : '');
    $('env-help').textContent = 'Set ' + prefix + 'HOST, ' + prefix + 'USERNAME and either ' +
      prefix + 'TOKEN or ' + prefix + 'PASSWORD in .env. The host must match exactly. Restart after editing .env.';
  }
  function hubProfile(profile) {
    const match = /^https:\/\/hub\.docker\.com\/u\/([a-z0-9._-]+)\/?$/.exec(profile.host);
    if (!match) return {...profile, discover:profile.discover ?? !profile.images?.length};
    return {...profile, host:'docker.io', prefix:match[1], discover:profile.discover ?? !profile.images?.length};
  }
  function isHub(host) {
    return ['docker.io','hub.docker.com','index.docker.io','registry-1.docker.io'].includes(host);
  }
  function catalog() {
    const hub = isHub($('host').value.trim());
    $('images').required = !$('discover').checked;
    const publicHub = hub && $('auth').value === 'anonymous';
    $('prefix-row').hidden = $('prefix').disabled = !hub && !$('discover').checked;
    $('prefix').required = hub && $('discover').checked;
    $('prefix-label').textContent = hub ? 'Docker Hub namespace' : 'Repository prefix';
    $('prefix').placeholder = hub ? 'kthse' : 'team';
    $('catalog-help').textContent = hub ? 'Lists public repositories in one user or organization. Enter private images explicitly.' : 'Requires catalog access. A blank prefix includes the whole visible catalog.';
    $('strategy').querySelector('[value="newest"]').disabled = !publicHub;
    if (!publicHub && $('strategy').value === 'newest') $('strategy').value = '';
    $('strategy-help').textContent = publicHub && $('prefix').value.trim() ? 'Automatic follows the most recent push in this namespace, including nonstandard tags.' : 'Automatic follows the highest stable X.Y.Z or vX.Y.Z tag, then latest.';
  }
  function applyHost() {
    const profile = hubProfile({host:$('host').value.trim(), images:$('images').value.trim()});
    if (profile.prefix) {
      $('host').value = profile.host;
      $('prefix').value = profile.prefix;
      if (!scopeChosen) $('discover').checked = profile.discover;
      if (!$('name').value) $('name').value = profile.prefix;
    }
    catalog();
  }
  function edit(index) {
    notice('');
    editing = index;
    scopeChosen = index !== undefined;
    const profile = hubProfile(data.registries?.[index] || {});
    $('profile-title').textContent = index === undefined ? 'Add registry' : 'Edit ' + profile.name;
    for (const field of ['name','host','platform','credentials','prefix']) $(field).value = profile[field] || '';
    $('auth').value = profile.auth || 'anonymous';
    $('strategy').value = profile.strategy || '';
    $('images').value = (profile.images || []).join('\n');
    $('discover').checked = !!profile.discover;
    configureLogin();
    catalog();
    $('profiles').hidden = $('run').hidden = true;
    $('profile').hidden = false;
    $('name').focus();
  }
  function target() {
    $('image').disabled = !$('target').value;
    $('image').value = '';
  }
  function profiles() {
    $('profile').hidden = true;
    $('profiles').hidden = false;
    const items = data.registries || [];
    const selected = $('target').value;
    $('target').replaceChildren(new Option('All configured profiles', ''));
    $('list').replaceChildren();
    $('run').hidden = !items.length;
    if (!items.length) $('list').append(element('p','Add a registry to follow specific images or discover repositories in its catalog.'));
    items.forEach((original, index) => {
      const p = hubProfile(original);
      $('target').add(new Option(p.name, p.name));
      const row = element('div','','entry');
      const about = element('div','');
      about.append(element('strong',p.name), element('small',p.host + ' · ' + (p.auth || 'anonymous') + (p.platform ? ' · ' + p.platform : '')));
      const refs = element('div','');
      const selections = [...(p.images || [])];
      if (p.discover) selections.unshift(p.prefix ? p.prefix + '/*' : 'All repositories');
      const newest = isHub(p.host) && p.prefix && (!p.auth || p.auth === 'anonymous');
      const mode = p.strategy || (newest ? 'newest' : 'stable');
      const modes = {all:'All published tags', newest:'Most recent push', stable:'Highest stable, then latest', latest:'Follow latest'};
      refs.append(element('span',selections.join(', ')),element('small',modes[mode]));
      const update = element('button','Edit','secondary');
      const remove = element('button','Delete','secondary delete');
      update.onclick = () => edit(index);
      remove.onclick = () => {
        if (!confirm('Delete registry profile ' + p.name + '? Existing scan history will be kept.')) return;
        const copy = structuredClone(data);
        copy.registries.splice(index, 1);
        if (!copy.registries.length) delete copy.registries;
        save(format(copy));
      };
      row.append(about,refs,update,remove);
      $('list').append(row);
    });
    if (items.some(p => p.name === selected)) $('target').value = selected;
    else if (items.length === 1) $('target').selectedIndex = 1;
    target();
  }
  function showDefaults(reset = false) {
    $('timeout').value = (!reset && data.timeout) || defaults.timeout;
    $('severity').value = (!reset && data.policy?.fail_at) || defaults.policy.fail_at;
    $('checks').replaceChildren();
    $('automatic').replaceChildren();
    for (const [field, value] of Object.entries(defaults.checks)) {
      if (Object.hasOwn(defaults.automatic, field)) {
        const label = element('label', labels[field]);
        const mode = document.createElement('select');
        mode.name = field;
        const installed = defaults.automatic[field];
        mode.add(new Option(installed ? 'Automatic · installed' : 'Automatic · not installed', 'auto'));
        mode.add(new Option('Always on', 'true'));
        mode.add(new Option('Off', 'false'));
        mode.value = reset ? 'auto' : String(data.checks?.[field] ?? 'auto');
        label.append(mode);
        $('automatic').append(label);
        continue;
      }
      const input = document.createElement('input');
      input.type = 'checkbox';
      input.name = field;
      input.checked = reset ? value : data.checks?.[field] ?? value;
      const label = element('label', labels[field] || field, 'check');
      label.prepend(input);
      $('checks').append(label);
    }
  }
  function render(response) {
    const doc = response.document;
    defaults = response;
    revision = doc.revision;
    $('path').textContent = doc.path;
    $('raw').value = doc.text;
    $('workspace').hidden = $('actions').hidden = false;
    dirty = false;
    try {
      data = JSON.parse(doc.text);
      profiles();
      showDefaults();
      views.forEach(button => button.disabled = false);
    } catch {
      view('json');
      views.forEach(button => button.disabled = button.dataset.view !== 'json');
      notice('The file has invalid JSON. Correct it here or edit the file and reload.',true);
      return;
    }
    notice(doc.backup ? 'Saved. Previous file backed up to ' + doc.backup : '');
  }
  async function load() {
    try { render(await api('load')); await poll(); }
    catch (e) { notice(e.message,true); }
  }
  async function save(text) {
    if (saving) return;
    saving = true;
    $('workspace').inert = true;
    try {
      const response = await api('save',{text});
      $('workspace').inert = false;
      render(response);
      if (!response.document.backup) notice('No changes to save.');
    } catch (e) { notice(e.message,true); }
    finally { saving = false; $('workspace').inert = false; }
  }
  function status(state) {
    clearTimeout(timer);
    $('progress').hidden = !state.message;
    $('message').textContent = state.message;
    $('cancel').hidden = !state.running;
    $('scan').disabled = $('preview').disabled = state.running;
    $('items').replaceChildren();
    for (const job of state.plan || state.result?.items || []) {
      const row = element('div','','entry');
      const label = element('div','');
      const ref = job.image || job.source;
      label.append(element('strong',ref),element('small',job.project));
      row.append(label,element('span',job.error || job.status || 'Ready'));
      if (job.run_id && state.stored) {
        const link = element('a','Open scan');
        link.href = '/scans/' + encodeURIComponent(job.run_id) + '?project=' + encodeURIComponent(job.project);
        row.append(link);
      }
      $('items').append(row);
    }
    if (state.running) timer = setTimeout(poll, 1200);
  }
  async function poll() {
    try { status(await api('status')); }
    catch (e) { notice(e.message,true); }
  }
  async function run(plan) {
    notice('');
    const scan = {name: $('target').value, image: $('image').value.trim(), all_tags: $('all-tags').checked, inventory_only: $('inventory').checked, plan};
    try {
      status(await api('scan',{scan}));
      $('progress').scrollIntoView({block:'nearest'});
    } catch (e) { notice(e.message,true); }
  }
  window.addEventListener('pageshow', event => { if (event.persisted) location.reload(); });
  $('reload').onclick = () => { if (canLeave()) load(); };
  views.forEach(button => button.onclick = () => {
    if (button.getAttribute('aria-pressed') === 'true' || !canLeave()) return;
    if (dirty || !$('profile').hidden) render(defaults);
    view(button.dataset.view);
    notice('');
  });
  $('workspace').oninput = event => { if (event.target.closest('form')) dirty = true; };
  window.addEventListener('beforeunload',event => { if (dirty) { event.preventDefault(); event.returnValue = true; } });
  $('add').onclick = () => edit();
  $('auth').onchange = () => { configureLogin(); catalog(); };
  $('credentials').oninput = configureLogin;
  $('host').onchange = applyHost;
  $('prefix').oninput = catalog;
  $('discover').onchange = () => { scopeChosen = true; catalog(); };
  $('images').oninput = () => {
    if (!scopeChosen) {
      $('discover').checked = !$('images').value.trim();
      catalog();
    }
  };
  $('discard').onclick = () => { dirty = false; profiles(); notice(''); };
  $('profile').onsubmit = event => {
    event.preventDefault();
    const copy = structuredClone(data);
    copy.registries ||= [];
    const p = {name:$('name').value.trim(), host:$('host').value.trim(), auth:$('auth').value};
    if ($('strategy').value) p.strategy = $('strategy').value;
    for (const field of ['credentials','platform','prefix']) {
      if (!$(field).disabled && $(field).value.trim()) p[field] = $(field).value.trim();
    }
    if ($('discover').checked) p.discover = true;
    const images = $('images').value.split('\n').map(x => x.trim()).filter(Boolean);
    if (images.length) p.images = images;
    copy.registries[editing ?? copy.registries.length] = p;
    save(format(copy));
  };
  $('target').onchange = target;
  $('preview').onclick = () => run(true);
  $('scan').onclick = () => run(false);
  $('cancel').onclick = async () => {
    try { status(await api('cancel')); } catch(e) { notice(e.message,true); }
  };
  $('defaults').onsubmit = event => {
    event.preventDefault();
    const copy = structuredClone(data);
    copy.timeout = $('timeout').value.trim();
    copy.policy ||= {};
    copy.policy.fail_at = $('severity').value;
    copy.checks ||= {};
    for (const mode of $('automatic').querySelectorAll('select')) {
      if (mode.value === 'auto') delete copy.checks[mode.name];
      else copy.checks[mode.name] = mode.value === 'true';
    }
    for (const input of $('checks').querySelectorAll('input')) copy.checks[input.name] = input.checked;
    save(format(copy));
  };
  $('reset-defaults').onclick = () => { showDefaults(true); dirty = true; };
  $('json').onsubmit = event => { event.preventDefault(); save($('raw').value); };
  $('format').onclick = () => {
    try { $('raw').value = format(JSON.parse($('raw').value)); dirty = true; }
    catch(e) { notice(e.message,true); }
  };
  load();
})();
