/* @ds-bundle: {"format":4,"namespace":"ModernAdmin","components":[{"name":"Button"},{"name":"Icon"},{"name":"Badge"},{"name":"Alert"},{"name":"TextField"},{"name":"Select"},{"name":"Checkbox"},{"name":"Switch"},{"name":"Card"},{"name":"StatCard"},{"name":"Table"},{"name":"Pagination"},{"name":"Tabs"},{"name":"PageHeader"},{"name":"Sidebar"},{"name":"Modal"},{"name":"EmptyState"}]} */
(function () {
  var React = window.React;
  var h = React.createElement;
  var useState = React.useState;
  var useEffect = React.useEffect;
  var useRef = React.useRef;
  var useId = React.useId || function () { var r = useRef(null); if (!r.current) r.current = 'ma-' + Math.random().toString(36).slice(2, 9); return r.current; };

  function cx() { return Array.prototype.filter.call(arguments, Boolean).join(' '); }
  function omit(o, keys) { var r = {}; for (var k in o) { if (Object.prototype.hasOwnProperty.call(o, k) && keys.indexOf(k) < 0) r[k] = o[k]; } return r; }
  function useControllable(value, defaultValue, onChange) {
    var s = useState(defaultValue);
    var controlled = value !== undefined;
    var current = controlled ? value : s[0];
    function set(next) { if (!controlled) s[1](next); if (onChange) onChange(next); }
    return [current, set];
  }

  var PATHS = {
    home: 'M3 10.5 12 3l9 7.5V20a1 1 0 0 1-1 1h-5v-6H9v6H4a1 1 0 0 1-1-1z',
    users: 'M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2M9 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM22 21v-2a4 4 0 0 0-3-3.87M16 3.13a4 4 0 0 1 0 7.75',
    settings: 'M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z',
    chart: 'M3 3v18h18M7 15l4-4 3 3 5-6',
    file: 'M14 3H6a1 1 0 0 0-1 1v16a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1V8zM14 3v5h5',
    search: 'M11 18a7 7 0 1 0 0-14 7 7 0 0 0 0 14zM21 21l-5-5',
    plus: 'M12 5v14M5 12h14',
    minus: 'M6 12h12',
    check: 'M5 12.5l4.5 4.5L19 7.5',
    x: 'M6 6l12 12M18 6 6 18',
    chevronDown: 'M6 9l6 6 6-6',
    chevronUp: 'M6 15l6-6 6 6',
    chevronLeft: 'M15 6l-6 6 6 6',
    chevronRight: 'M9 6l6 6-6 6',
    info: 'M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM12 11v5M12 8h.01',
    alert: 'M12 3 2 20h20zM12 10v4M12 17h.01',
    checkCircle: 'M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM8 12l3 3 5-6',
    xCircle: 'M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM9 9l6 6M15 9l-6 6',
    more: 'M5 12h.01M12 12h.01M19 12h.01',
    trash: 'M4 7h16M10 11v6M14 11v6M6 7l1 13a1 1 0 0 0 1 1h8a1 1 0 0 0 1-1l1-13M9 7V4h6v3',
    edit: 'M4 20h4L19 9l-4-4L4 16zM14 6l4 4',
    inbox: 'M3 13h5l2 3h4l2-3h5M5 5h14l2 8v6a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1v-6z',
    logout: 'M15 4h4a1 1 0 0 1 1 1v14a1 1 0 0 1-1 1h-4M10 17l5-5-5-5M15 12H3',
    bell: 'M6 8a6 6 0 1 1 12 0c0 7 3 9 3 9H3s3-2 3-9M10.3 21a1.94 1.94 0 0 0 3.4 0',
    download: 'M12 4v12M7 11l5 5 5-5M4 20h16',
    filter: 'M3 5h18l-7 8v6l-4 2v-8z',
    sort: 'M8 4v16M4 8l4-4 4 4M16 20V4M12 16l4 4 4-4'
  };

  function Icon(p) {
    var size = p.size || 20;
    return h('svg', {
      className: cx('ma-icon', p.className), width: size, height: size, viewBox: '0 0 24 24',
      fill: 'none', stroke: 'currentColor', strokeWidth: 1.75, strokeLinecap: 'round', strokeLinejoin: 'round',
      'aria-hidden': p.label ? undefined : true, role: p.label ? 'img' : undefined, 'aria-label': p.label
    }, h('path', { d: PATHS[p.name] || '' }));
  }
  Icon.names = Object.keys(PATHS);

  function Button(p) {
    var variant = p.variant || 'secondary', size = p.size || 'md';
    var iconOnly = p.icon && (p.children === undefined || p.children === null);
    var iconSize = size === 'sm' ? 16 : 18;
    var rest = omit(p, ['variant', 'size', 'icon', 'iconRight', 'loading', 'children', 'className', 'disabled']);
    return h('button', Object.assign({ type: 'button' }, rest, {
      className: cx('ma-btn', 'ma-btn--' + variant, 'ma-btn--' + size, iconOnly && 'ma-btn--icon', p.loading && 'is-loading', p.className),
      disabled: p.disabled || p.loading, 'aria-busy': p.loading || undefined
    }),
      p.loading ? h('span', { className: 'ma-spinner', 'aria-hidden': true }) : (p.icon ? h(Icon, { name: p.icon, size: iconSize }) : null),
      iconOnly ? null : h('span', null, p.children),
      p.iconRight && !iconOnly ? h(Icon, { name: p.iconRight, size: iconSize }) : null
    );
  }

  function Badge(p) {
    var tone = p.tone || 'neutral';
    return h('span', { className: cx('ma-badge', 'ma-badge--' + tone, p.className) },
      p.dot ? h('span', { className: 'ma-badge-dot', 'aria-hidden': true }) : null, p.children);
  }

  var TONE_ICON = { info: 'info', success: 'checkCircle', warning: 'alert', danger: 'xCircle' };
  function Alert(p) {
    var tone = p.tone || 'info';
    return h('div', { className: cx('ma-alert', 'ma-alert--' + tone, p.className), role: tone === 'danger' ? 'alert' : 'status' },
      h(Icon, { name: TONE_ICON[tone], className: 'ma-alert-icon' }),
      h('div', { className: 'ma-alert-body' },
        p.title ? h('div', { className: 'ma-alert-title' }, p.title) : null,
        p.children ? h('div', { className: 'ma-alert-text' }, p.children) : null,
        p.action ? h('div', { className: 'ma-alert-action' }, p.action) : null),
      p.onClose ? h('button', { type: 'button', className: 'ma-alert-close', onClick: p.onClose, 'aria-label': 'Dismiss' }, h(Icon, { name: 'x', size: 16 })) : null
    );
  }

  function Field(p, id, control) {
    return h('div', { className: cx('ma-field', p.error && 'is-invalid', p.className) },
      p.label ? h('label', { className: 'ma-label', htmlFor: id }, p.label, p.required ? h('span', { className: 'ma-required', 'aria-hidden': true }, ' *') : null) : null,
      control,
      p.error ? h('div', { className: 'ma-hint ma-error', id: id + '-msg' }, h(Icon, { name: 'alert', size: 14 }), p.error)
        : p.hint ? h('div', { className: 'ma-hint', id: id + '-msg' }, p.hint) : null
    );
  }

  function TextField(p) {
    var auto = useId(); var id = p.id || auto;
    var rest = omit(p, ['label', 'hint', 'error', 'icon', 'className', 'id']);
    var input = h('div', { className: 'ma-input-wrap' },
      p.icon ? h(Icon, { name: p.icon, size: 18, className: 'ma-input-icon' }) : null,
      h('input', Object.assign({ type: 'text' }, rest, {
        id: id, className: cx('ma-input', p.icon && 'ma-input--with-icon'),
        'aria-invalid': p.error ? true : undefined, 'aria-describedby': (p.error || p.hint) ? id + '-msg' : undefined
      })));
    return Field(p, id, input);
  }

  function Select(p) {
    var auto = useId(); var id = p.id || auto;
    var rest = omit(p, ['label', 'hint', 'error', 'options', 'className', 'id', 'placeholder']);
    var opts = (p.options || []).map(function (o) { return h('option', { key: o.value, value: o.value, disabled: o.disabled }, o.label); });
    if (p.placeholder) opts.unshift(h('option', { key: '__ph', value: '', disabled: true }, p.placeholder));
    var control = h('div', { className: 'ma-input-wrap ma-select' },
      h('select', Object.assign({}, rest, {
        id: id, className: 'ma-input',
        defaultValue: p.value === undefined && p.defaultValue === undefined && p.placeholder ? '' : p.defaultValue,
        'aria-invalid': p.error ? true : undefined, 'aria-describedby': (p.error || p.hint) ? id + '-msg' : undefined
      }), opts),
      h(Icon, { name: 'chevronDown', size: 18, className: 'ma-select-chevron' }));
    return Field(p, id, control);
  }

  function Checkbox(p) {
    var ref = useRef(null);
    useEffect(function () { if (ref.current) ref.current.indeterminate = !!p.indeterminate; }, [p.indeterminate]);
    var rest = omit(p, ['label', 'description', 'indeterminate', 'className']);
    return h('label', { className: cx('ma-check', p.disabled && 'is-disabled', p.className) },
      h('span', { className: 'ma-check-box' },
        h('input', Object.assign({ type: 'checkbox', ref: ref }, rest)),
        h(Icon, { name: p.indeterminate ? 'minus' : 'check', size: 14, className: 'ma-check-mark' })),
      (p.label || p.description) ? h('span', { className: 'ma-check-text' },
        p.label ? h('span', { className: 'ma-check-label' }, p.label) : null,
        p.description ? h('span', { className: 'ma-check-desc' }, p.description) : null) : null
    );
  }

  function Switch(p) {
    var st = useControllable(p.checked, !!p.defaultChecked, p.onChange);
    return h('label', { className: cx('ma-switch-row', p.disabled && 'is-disabled', p.className) },
      h('button', {
        type: 'button', role: 'switch', 'aria-checked': !!st[0], disabled: p.disabled, 'aria-label': p.label ? undefined : p['aria-label'],
        className: 'ma-switch', onClick: function () { st[1](!st[0]); }
      }, h('span', { className: 'ma-switch-thumb' })),
      p.label ? h('span', { className: 'ma-switch-label' }, p.label) : null
    );
  }

  function Card(p) {
    var hasHeader = p.title || p.actions;
    return h('section', { className: cx('ma-card', p.className) },
      hasHeader ? h('header', { className: 'ma-card-header' },
        h('div', null,
          p.title ? h('h3', { className: 'ma-card-title' }, p.title) : null,
          p.description ? h('p', { className: 'ma-card-desc' }, p.description) : null),
        p.actions ? h('div', { className: 'ma-card-actions' }, p.actions) : null) : null,
      h('div', { className: cx('ma-card-body', p.flush && 'ma-card-body--flush') }, p.children),
      p.footer ? h('footer', { className: 'ma-card-footer' }, p.footer) : null
    );
  }

  function StatCard(p) {
    var trend = p.trend || 'flat';
    var good = p.good !== undefined ? p.good : trend === 'up';
    var tone = trend === 'flat' ? 'flat' : (good ? 'good' : 'bad');
    return h('div', { className: cx('ma-card ma-stat', p.className) },
      h('div', { className: 'ma-stat-top' },
        h('span', { className: 'ma-stat-label' }, p.label),
        p.icon ? h('span', { className: 'ma-stat-icon' }, h(Icon, { name: p.icon, size: 18 })) : null),
      h('div', { className: 'ma-stat-value' }, p.value),
      (p.delta || p.hint) ? h('div', { className: 'ma-stat-foot' },
        p.delta ? h('span', { className: 'ma-stat-delta ma-stat-delta--' + tone },
          trend !== 'flat' ? h(Icon, { name: trend === 'up' ? 'chevronUp' : 'chevronDown', size: 14 }) : null, p.delta) : null,
        p.hint ? h('span', { className: 'ma-stat-hint' }, p.hint) : null) : null
    );
  }

  function Table(p) {
    var cols = p.columns || [];
    var rows = p.rows || [];
    var keyOf = function (r, i) { return p.rowKey ? r[p.rowKey] : (r.id !== undefined ? r.id : i); };
    var sortSt = useControllable(p.sort, p.defaultSort || null, p.onSortChange);
    var selSt = useControllable(p.selected, [], p.onSelectionChange);
    var sort = sortSt[0], selected = selSt[0] || [];
    var shown = rows.slice();
    if (sort && !p.onSortChange) {
      shown.sort(function (a, b) {
        var x = a[sort.key], y = b[sort.key];
        var c = (typeof x === 'number' && typeof y === 'number') ? x - y : String(x).localeCompare(String(y), undefined, { numeric: true });
        return sort.dir === 'desc' ? -c : c;
      });
    }
    var allKeys = shown.map(keyOf);
    var allOn = allKeys.length > 0 && allKeys.every(function (k) { return selected.indexOf(k) >= 0; });
    var someOn = !allOn && allKeys.some(function (k) { return selected.indexOf(k) >= 0; });
    function toggle(k) { selSt[1](selected.indexOf(k) >= 0 ? selected.filter(function (x) { return x !== k; }) : selected.concat([k])); }
    function header(c) {
      var active = sort && sort.key === c.key;
      var label = c.header;
      if (c.sortable) {
        label = h('button', {
          type: 'button', className: cx('ma-th-sort', active && 'is-active'),
          onClick: function () { sortSt[1]({ key: c.key, dir: active && sort.dir === 'asc' ? 'desc' : 'asc' }); }
        }, c.header, h(Icon, { name: active ? (sort.dir === 'asc' ? 'chevronUp' : 'chevronDown') : 'sort', size: 14 }));
      }
      return h('th', {
        key: c.key, scope: 'col', style: { width: c.width, textAlign: c.align || 'left' },
        'aria-sort': active ? (sort.dir === 'asc' ? 'ascending' : 'descending') : undefined
      }, label);
    }
    var head = h('thead', null, h('tr', null,
      p.selectable ? h('th', { className: 'ma-td-check' }, h(Checkbox, { checked: allOn, indeterminate: someOn, onChange: function () { selSt[1](allOn ? [] : allKeys); }, 'aria-label': 'Select all rows' })) : null,
      cols.map(header),
      p.rowActions ? h('th', { className: 'ma-td-actions' }, h('span', { className: 'ma-sr' }, 'Actions')) : null));
    var body = shown.length === 0
      ? h('tbody', null, h('tr', null, h('td', { colSpan: cols.length + (p.selectable ? 1 : 0) + (p.rowActions ? 1 : 0), className: 'ma-td-empty' }, p.empty || 'No results.')))
      : h('tbody', null, shown.map(function (r, i) {
        var k = keyOf(r, i), on = selected.indexOf(k) >= 0;
        return h('tr', { key: k, className: on ? 'is-selected' : undefined, 'aria-selected': p.selectable ? on : undefined },
          p.selectable ? h('td', { className: 'ma-td-check' }, h(Checkbox, { checked: on, onChange: function () { toggle(k); }, 'aria-label': 'Select row' })) : null,
          cols.map(function (c) { return h('td', { key: c.key, style: { textAlign: c.align || 'left' } }, c.render ? c.render(r) : r[c.key]); }),
          p.rowActions ? h('td', { className: 'ma-td-actions' }, p.rowActions(r)) : null);
      }));
    return h('div', { className: cx('ma-table-wrap', p.className) },
      p.toolbar ? h('div', { className: 'ma-table-toolbar' }, p.toolbar) : null,
      h('div', { className: 'ma-table-scroll' }, h('table', { className: 'ma-table' }, p.caption ? h('caption', { className: 'ma-sr' }, p.caption) : null, head, body)),
      p.footer ? h('div', { className: 'ma-table-footer' }, p.footer) : null);
  }

  function Pagination(p) {
    var st = useControllable(p.page, p.defaultPage || 1, p.onChange);
    var page = st[0], count = Math.max(1, p.pageCount || 1);
    var pages = [];
    for (var i = 1; i <= count; i++) {
      if (i === 1 || i === count || Math.abs(i - page) <= 1) pages.push(i);
      else if (pages[pages.length - 1] !== '…') pages.push('…');
    }
    var size = p.pageSize || 10, total = p.total;
    return h('nav', { className: cx('ma-pagination', p.className), 'aria-label': 'Pagination' },
      h('span', { className: 'ma-pagination-info' }, total !== undefined
        ? 'Showing ' + ((page - 1) * size + 1) + '–' + Math.min(page * size, total) + ' of ' + total
        : 'Page ' + page + ' of ' + count),
      h('div', { className: 'ma-pagination-pages' },
        h('button', { type: 'button', className: 'ma-page-btn', disabled: page <= 1, onClick: function () { st[1](page - 1); }, 'aria-label': 'Previous page' }, h(Icon, { name: 'chevronLeft', size: 16 })),
        pages.map(function (n, idx) {
          return n === '…' ? h('span', { key: 'e' + idx, className: 'ma-page-gap' }, '…')
            : h('button', { key: n, type: 'button', className: cx('ma-page-btn', n === page && 'is-active'), 'aria-current': n === page ? 'page' : undefined, onClick: function () { st[1](n); } }, n);
        }),
        h('button', { type: 'button', className: 'ma-page-btn', disabled: page >= count, onClick: function () { st[1](page + 1); }, 'aria-label': 'Next page' }, h(Icon, { name: 'chevronRight', size: 16 }))));
  }

  function Tabs(p) {
    var tabs = p.tabs || [];
    var st = useControllable(p.value, p.defaultValue || (tabs[0] && tabs[0].id), p.onChange);
    return h('div', { className: cx('ma-tabs', p.className), role: 'tablist' },
      tabs.map(function (t) {
        var on = t.id === st[0];
        return h('button', { key: t.id, type: 'button', role: 'tab', 'aria-selected': on, tabIndex: on ? 0 : -1, className: 'ma-tab', onClick: function () { st[1](t.id); } },
          t.label, t.count !== undefined ? h('span', { className: 'ma-tab-count' }, t.count) : null);
      }));
  }

  function PageHeader(p) {
    var crumbs = p.breadcrumbs || [];
    return h('div', { className: cx('ma-page-header', p.className) },
      h('div', { className: 'ma-page-header-main' },
        crumbs.length ? h('nav', { className: 'ma-crumbs', 'aria-label': 'Breadcrumb' }, crumbs.map(function (c, i) {
          return h(React.Fragment, { key: i }, i > 0 ? h(Icon, { name: 'chevronRight', size: 14 }) : null,
            h('span', { 'aria-current': i === crumbs.length - 1 ? 'page' : undefined }, c));
        })) : null,
        h('h1', { className: 'ma-page-title' }, p.title),
        p.description ? h('p', { className: 'ma-page-desc' }, p.description) : null),
      p.actions ? h('div', { className: 'ma-page-actions' }, p.actions) : null);
  }

  function Sidebar(p) {
    var st = useControllable(p.activeId, p.defaultActiveId, p.onSelect);
    var sections = p.sections || [];
    return h('aside', { className: cx('ma-sidebar', p.className) },
      p.brand ? h('div', { className: 'ma-sidebar-brand' },
        h('span', { className: 'ma-sidebar-mark', 'aria-hidden': true }, String(p.brand).charAt(0)),
        h('span', { className: 'ma-sidebar-name' }, p.brand)) : null,
      h('nav', { className: 'ma-sidebar-nav', 'aria-label': 'Main' }, sections.map(function (s, si) {
        return h('div', { key: si, className: 'ma-nav-section' },
          s.label ? h('div', { className: 'ma-nav-label' }, s.label) : null,
          (s.items || []).map(function (it) {
            var on = it.id === st[0];
            return h('button', { key: it.id, type: 'button', className: cx('ma-nav-item', on && 'is-active'), 'aria-current': on ? 'page' : undefined, onClick: function () { st[1](it.id); } },
              it.icon ? h(Icon, { name: it.icon, size: 20 }) : null,
              h('span', { className: 'ma-nav-text' }, it.label),
              it.badge !== undefined ? h('span', { className: 'ma-nav-badge' }, it.badge) : null);
          }));
      })),
      p.footer ? h('div', { className: 'ma-sidebar-footer' }, p.footer) : null);
  }

  function Modal(p) {
    var auto = useId();
    useEffect(function () {
      if (!p.open || !p.onClose) return;
      function onKey(e) { if (e.key === 'Escape') p.onClose(); }
      document.addEventListener('keydown', onKey);
      return function () { document.removeEventListener('keydown', onKey); };
    }, [p.open, p.onClose]);
    if (!p.open) return null;
    return h('div', { className: cx('ma-modal-overlay', p.inline && 'ma-modal-overlay--inline'), onClick: function (e) { if (e.target === e.currentTarget && p.onClose) p.onClose(); } },
      h('div', { className: cx('ma-modal', 'ma-modal--' + (p.size || 'md'), p.className), role: p.tone === 'danger' ? 'alertdialog' : 'dialog', 'aria-modal': true, 'aria-labelledby': auto + '-t' },
        h('div', { className: 'ma-modal-header' },
          h('div', null,
            h('h2', { className: 'ma-modal-title', id: auto + '-t' }, p.title),
            p.description ? h('p', { className: 'ma-modal-desc' }, p.description) : null),
          p.onClose ? h(Button, { variant: 'ghost', size: 'sm', icon: 'x', 'aria-label': 'Close', onClick: p.onClose }) : null),
        p.children ? h('div', { className: 'ma-modal-body' }, p.children) : null,
        p.footer ? h('div', { className: 'ma-modal-footer' }, p.footer) : null));
  }

  function EmptyState(p) {
    return h('div', { className: cx('ma-empty', p.className) },
      h('span', { className: 'ma-empty-icon' }, h(Icon, { name: p.icon || 'inbox', size: 24 })),
      h('h3', { className: 'ma-empty-title' }, p.title),
      p.description ? h('p', { className: 'ma-empty-desc' }, p.description) : null,
      p.action ? h('div', { className: 'ma-empty-action' }, p.action) : null);
  }

  var api = { Button: Button, Icon: Icon, Badge: Badge, Alert: Alert, TextField: TextField, Select: Select, Checkbox: Checkbox, Switch: Switch, Card: Card, StatCard: StatCard, Table: Table, Pagination: Pagination, Tabs: Tabs, PageHeader: PageHeader, Sidebar: Sidebar, Modal: Modal, EmptyState: EmptyState };
  window.ModernAdmin = Object.assign(window.ModernAdmin || {}, api);
})();
