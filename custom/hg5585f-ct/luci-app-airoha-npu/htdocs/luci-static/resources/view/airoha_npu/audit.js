'use strict';
'require view';
'require poll';
'require rpc';
'require ui';

var callSnapshot = rpc.declare({
	object: 'luci.airoha_npu',
	method: 'getAuditSnapshot',
});
var callConfig = rpc.declare({
	object: 'luci.airoha_npu',
	method: 'setAuditConfig',
	params: [
		'enabled',
		'dpi_mode',
		'port_scan_thresh',
		'fanout_thresh',
		'flow_flood_thresh',
		'max_sample_pkts',
	],
});
var callRules = rpc.declare({
	object: 'luci.airoha_npu',
	method: 'setAuditRules',
	params: ['rules'],
});

var callUpload = rpc.declare({
	object: 'luci.airoha_npu',
	method: 'uploadOafFile',
	params: ['target', 'mode', 'hex'],
});
var callRead = rpc.declare({
	object: 'luci.airoha_npu',
	method: 'readOafFile',
	params: ['target', 'offset', 'length'],
});
var callCompile = rpc.declare({
	object: 'luci.airoha_npu',
	method: 'compileOafDb',
});
var callClear = rpc.declare({
	object: 'luci.airoha_npu',
	method: 'clearOafRules',
	params: ['target'],
});

var css = [
	'.na-root{--na-bg:var(--surface-color,var(--background-color-high,#fff));--na-sub:var(--surface-muted,var(--background-color-medium,#f5f7fa));--na-fg:var(--text-color-highest,#172033);--na-muted:var(--text-color-medium,#64748b);--na-border:var(--border-color,#d8dee9);--na-primary:var(--primary-color-high,#2563eb);display:flex;flex-direction:column;gap:14px;color:var(--na-fg)}',
	'.na-root *{box-sizing:border-box}.na-card{background:var(--na-bg);border:1px solid var(--na-border);border-radius:12px;padding:16px;min-width:0;box-shadow:0 6px 22px rgba(15,23,42,.04)}.na-title{font-size:15px;font-weight:700;margin:0}.na-subtitle,.na-muted,.na-connection{font-size:11px;color:var(--na-muted)}.na-subtitle{margin:4px 0 0}.na-toolbar,.na-header,.na-header-main,.na-toolbar-group{display:flex;flex-wrap:wrap;gap:10px;align-items:center}.na-toolbar,.na-header{justify-content:space-between}.na-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px}',
	'.na-controls{display:grid;grid-template-columns:repeat(7,minmax(0,1fr));gap:8px;align-items:end;margin-top:15px}.na-field{display:flex;flex-direction:column;gap:5px;font-size:11px;color:var(--na-muted);min-width:0}.na-field input,.na-field select,.na-toolbar input,.na-toolbar select{height:32px;min-width:0;margin:0;padding:0 8px;background:var(--na-bg);color:var(--na-fg);border:1px solid var(--na-border);border-radius:6px}.na-field input[type=checkbox]{width:18px;height:18px}.na-btn{height:32px;padding:0 11px;border:1px solid var(--na-border);border-radius:6px;background:var(--na-bg);color:var(--na-fg);cursor:pointer;white-space:nowrap}.na-btn:hover{border-color:var(--na-primary)}.na-btn-primary{background:var(--na-primary);border-color:var(--na-primary);color:#fff}.na-btn:disabled{opacity:.55;cursor:wait}.na-dirty{color:#b45309;font-size:11px;font-weight:600}',
	'.na-status{display:inline-flex;align-items:center;gap:6px;padding:4px 9px;border-radius:999px;font-size:11px;font-weight:700;background:#64748b;color:#fff}.na-status:before{content:"";width:7px;height:7px;border-radius:50%;background:currentColor}.na-status.na-ok{background:#15803d}.na-status.na-warn{background:#b45309}.na-status.na-err{background:#b91c1c}',
	'.na-chart-head{display:flex;flex-wrap:wrap;gap:4px 8px;align-items:center;justify-content:space-between;margin-bottom:6px;min-width:0}.na-kpis,.na-legend,.na-tags,.na-filter-bar{display:flex;flex-wrap:wrap;gap:5px}.na-kpi{display:inline-flex;gap:4px;align-items:baseline;padding:2px 6px;background:var(--na-sub);border:1px solid var(--na-border);border-radius:6px;font-size:11px}.na-legend-item{display:inline-flex;align-items:center;gap:5px;border:1px solid transparent;border-radius:6px;padding:2px 4px;background:transparent;color:var(--na-fg);font-size:11px;cursor:pointer}.na-legend-item:hover,.na-legend-item.na-selected{border-color:var(--na-border);background:var(--na-sub)}.na-swatch{width:7px;height:7px;flex:0 0 7px;border-radius:50%;display:inline-block}.na-chart-text{font-size:10px;fill:var(--na-muted)}.na-chart-grid{stroke:var(--na-border);stroke-dasharray:3 5;stroke-width:1}.na-chart-line{fill:none;stroke-width:1.75;stroke-linecap:round;stroke-linejoin:round}.na-empty{padding:22px;text-align:center;color:var(--na-muted);font-size:12px}.na-donut-center{font-size:24px;font-weight:700;fill:var(--na-fg)}.na-donut-caption{font-size:11px;fill:var(--na-muted)}',
	'.na-bar-list{display:flex;flex-direction:column;gap:9px}.na-bar-row{display:grid;grid-template-columns:minmax(90px,1fr) minmax(100px,2fr) auto;gap:8px;align-items:center;padding:4px;border-radius:6px;cursor:pointer}.na-bar-row:hover{background:var(--na-sub)}.na-bar-host{font-size:11px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}.na-bar-track{height:8px;border-radius:99px;background:var(--na-border);overflow:hidden}.na-bar-fill{height:100%;border-radius:99px;background:linear-gradient(90deg,#2563eb,#7c3aed)}.na-bar-count{font-size:11px;color:var(--na-muted)}.na-client-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(220px,1fr));gap:10px}.na-client{border:1px solid var(--na-border);border-radius:9px;padding:11px;background:var(--na-sub);cursor:pointer;transition:transform .15s,border-color .15s}.na-client:hover{transform:translateY(-2px);border-color:var(--na-primary)}.na-client.na-selected{border-color:var(--na-primary);box-shadow:0 0 0 2px rgba(37,99,235,.15)}.na-client-head{display:flex;align-items:center;justify-content:space-between;gap:8px}.na-client-ip{font-weight:700;font-size:13px}.na-client-body{display:flex;gap:10px;align-items:center;margin-top:9px}.na-gauge{width:62px;height:62px;flex:0 0 62px}.na-gauge-track{stroke:var(--na-border);stroke-width:7;fill:none}.na-gauge-value{stroke-width:7;fill:none;stroke-linecap:round;transform:rotate(-90deg);transform-origin:50% 50%}.na-gauge-text{font-size:14px;font-weight:700;fill:var(--na-fg);text-anchor:middle;dominant-baseline:middle}.na-client-stats{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:5px;flex:1}.na-stat{font-size:10px;color:var(--na-muted)}.na-stat strong{display:block;color:var(--na-fg);font-size:13px}.na-tag{display:inline-flex;padding:3px 6px;border-radius:999px;background:rgba(217,119,6,.14);color:#b45309;font-size:10px;font-weight:700}.na-tag.red{background:rgba(220,38,38,.14);color:#b91c1c}.na-filter-chip{display:inline-flex;align-items:center;gap:6px;border-radius:999px;padding:4px 8px;background:rgba(37,99,235,.12);color:var(--na-primary);font-size:11px}.na-filter-chip button{border:0;background:transparent;color:inherit;cursor:pointer;font-weight:700;padding:0}',
	'.na-table{overflow:auto;border:1px solid var(--na-border);border-radius:8px}.na-table table{width:100%;border-collapse:collapse;min-width:760px;font-size:12px;margin:0;background:var(--na-bg);color:var(--na-fg)}.na-table th,.na-table td{text-align:left;padding:8px;border-bottom:1px solid var(--na-border);white-space:nowrap}.na-table th{background:var(--na-sub);color:var(--na-muted);font-weight:600}.na-table tr:last-child td{border-bottom:0}.na-table .na-host{white-space:normal;overflow-wrap:anywhere;min-width:160px}.na-badge{display:inline-block;padding:3px 7px;border-radius:999px;font-size:10px;font-weight:700;background:#64748b;color:#fff}.na-badge.ok{background:#15803d}.na-badge.warn{background:#b45309}.na-badge.err{background:#b91c1c}.na-badge.quic{background:#7c3aed}.na-rule-row input,.na-rule-row select{height:29px;margin:0}.na-rule-row td{vertical-align:middle}.na-notice{padding:18px;border-left:4px solid var(--na-primary);background:var(--na-sub);border-radius:8px}.na-alert-title{font-size:13px;margin:0 0 8px}',
	'@media(max-width:800px){.na-grid{grid-template-columns:1fr}}@media(max-width:560px){.na-card{padding:12px}}',
	'@media(prefers-color-scheme:dark){:root:not([data-argon-mode="light"]):not([data-darkmode="false"]) .na-root{--na-bg:var(--surface-color,var(--background-color-high,#252526));--na-sub:var(--surface-muted,var(--background-color-medium,#1e1e1e));--na-fg:var(--text-color-highest,#e6e6e6);--na-muted:var(--text-color-medium,#adb5bd);--na-border:var(--border-color,#454545)}}:root[data-argon-mode="dark"] .na-root,[data-darkmode="true"] .na-root{--na-bg:var(--surface-color,var(--background-color-high,#252526));--na-sub:var(--surface-muted,var(--background-color-medium,#1e1e1e));--na-fg:var(--text-color-highest,#e6e6e6);--na-muted:var(--text-color-medium,#adb5bd);--na-border:var(--border-color,#454545)}',
	'.na-card{border-radius:8px}.na-root .na-table tr,.na-root .na-table td{background:transparent;color:inherit}.na-bar-fill{display:block}.na-alert-title{margin-top:12px}.na-bar-row:focus-visible,.na-client:focus-visible{outline:2px solid var(--na-primary)}@media(prefers-reduced-motion:reduce){.na-client{transition:none}}',
	'.na-root,.na-grid>*{min-width:0}.na-root .na-table{max-width:100%}.na-root .na-table table{width:100%}.na-bar-row{width:100%;text-align:left;background:transparent;color:var(--na-fg);border:0}.na-bar-row[aria-pressed="true"]{background:var(--na-sub)}.na-toolbar-group,.na-toolbar-group input{max-width:100%}@media(max-width:560px){.na-bar-row{grid-template-columns:minmax(0,1fr) minmax(24px,1fr) auto}}',
	'.na-tabs{display:flex;flex-wrap:wrap;gap:0 4px;margin:0;border-bottom:1px solid var(--na-border)}.na-tabs .na-btn{border:0;border-bottom:2px solid transparent;border-radius:0;height:32px;background:none}.na-tabs [aria-selected="true"]{color:var(--na-primary);border-bottom-color:currentColor;font-weight:700}.na-pane{display:grid;gap:12px;min-width:0}.na-pane[hidden]{display:none}.na-strip{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px}.na-summary{padding:11px 13px;border-top:2px solid var(--na-accent);overflow-wrap:anywhere}.na-summary strong{display:block;font-size:19px;margin:2px 0 3px;font-variant-numeric:tabular-nums}.na-summary small{display:block;color:var(--na-muted);line-height:1.4}.na-summary h3{margin:0;font-size:11px;color:var(--na-muted)}',
	'.na-block{margin-top:12px}.na-stack{display:grid;gap:8px}.na-link{border:0;background:none;color:var(--na-primary);padding:2px 0;cursor:pointer;text-align:left}.na-link:hover{text-decoration:underline}.na-meta{display:block;font-size:11px;color:var(--na-muted);overflow-wrap:anywhere}.na-app{background:#0f766e}.na-category{background:#475569}.na-rule-editor{width:100%;min-height:180px;resize:vertical;padding:10px;background:var(--na-sub);color:var(--na-fg);border:1px solid var(--na-border);border-radius:6px;font-family:monospace}.na-file-actions{padding-top:10px}.na-file-actions .na-btn{height:auto;min-height:32px;white-space:normal}.na-file-actions input{max-width:100%;color:var(--na-fg)}.na-transfer{color:var(--na-muted);font-size:11px}.na-pill-line{display:flex;flex-wrap:wrap;gap:4px;align-items:center}.na-domain{display:grid;grid-template-columns:minmax(0,1fr) minmax(30px,.5fr);width:100%;gap:8px;align-items:center}.na-domain span{overflow-wrap:anywhere}.na-domain .na-bar-count{display:block}.na-chart-legend{display:flex;gap:7px;flex-wrap:wrap;margin:5px 0}.na-bar-track.na-share{display:inline-block;width:70px;vertical-align:middle;margin-right:6px}',
	'.na-root h2.na-title,.na-root h3.na-title,.na-root .na-summary h3{padding:0;background:none;border:0;box-shadow:none;color:inherit;line-height:1.35}.na-root .na-summary h3{color:var(--na-muted)}.na-root .na-summary small.na-pill-line{display:flex;margin-top:2px}.na-root .na-header .na-title{font-size:17px}',
	'.na-root.cbi-map{container-type:inline-size;width:100%;max-width:100%;margin:0;gap:10px}.na-root .na-header,.na-root .na-header-main,.na-header .na-toolbar-group{gap:8px;min-width:0}.na-connection,.na-pill{display:inline-flex;align-items:center;gap:4px;padding:2px 6px;border:1px solid var(--na-border);border-radius:99px;background:var(--na-sub);font-size:10.5px;font-variant-numeric:tabular-nums}.na-header .na-btn{height:29px;padding:0 8px}.na-control-strip{padding:7px 13px;margin:0}.na-control-strip summary{cursor:pointer;font-size:12px}.na-controls{grid-template-columns:repeat(auto-fit,minmax(110px,1fr));margin-top:8px}.na-controls .na-btn{white-space:normal}',
	'.na-root .na-legend-item,.na-root .na-link,.na-root .na-domain{height:auto;min-height:0;line-height:1.35}.na-root .na-legend-item{min-height:22px}.na-root .na-badge{line-height:1.2}.na-root .na-legend-item:focus-visible,.na-root .na-link:focus-visible,.na-root .na-btn:focus-visible{outline:2px solid var(--na-primary);outline-offset:-2px}.na-root .na-kpi{line-height:1.3}',
	'.na-pipeline-card,.na-overview-card{padding:12px 14px;line-height:1.35;overflow-wrap:anywhere}.na-pipeline-card .na-chart-head{margin-bottom:8px}.na-stages{display:grid;grid-template-columns:minmax(0,1fr) 24px minmax(0,1fr) 24px minmax(0,1fr) 24px minmax(0,1fr);align-items:stretch}.na-stage,.na-core{display:grid;align-content:start;gap:3px;padding:8px 10px;background:var(--na-sub);border:1px solid var(--na-border);border-radius:7px;min-width:0}.na-stage strong,.na-core strong{font-size:12px}.na-stage .na-muted{font-variant-numeric:tabular-nums}.na-arrow{width:24px;height:12px;align-self:center;fill:none;stroke:var(--na-primary);stroke-width:1.5;opacity:.45}.na-arrow.na-running{opacity:1}.na-arrow.na-running .na-flow{stroke-dasharray:4 3;animation:na-flow .8s linear infinite}@keyframes na-flow{to{stroke-dashoffset:-7}}.na-ring-meters{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:4px}.na-ring-meters .na-bar-track{height:3px}.na-ring-meters .na-bar-fill{background:#0d9488}.na-core-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:8px;margin-top:8px}.na-core{padding:5px 8px}.na-core .na-pill{background:var(--na-bg);padding:1px 4px}.na-core-dot{display:inline-block;width:7px;height:7px;margin-right:4px;background:#94a3b8;border-radius:50%;vertical-align:1px}.na-core-dot.na-running{background:#16a34a}',
	'.na-analytics{display:grid;grid-template-columns:minmax(0,1.35fr) minmax(0,1fr);gap:12px;align-items:stretch}.na-analytics.na-analytics-activity{grid-template-columns:minmax(0,1.15fr) minmax(0,1fr)}.na-plot svg{display:block;width:100%}.na-throughput{height:175px}.na-throughput-legend{gap:3px 10px}.na-throughput-legend .na-legend-item{padding:0;font-size:11.5px;cursor:default}.na-composition{display:flex;flex-direction:column}.na-segmented{display:flex;flex-wrap:wrap;gap:2px;padding:2px;background:var(--na-sub);border:1px solid var(--na-border);border-radius:7px}.na-segmented .na-legend-item[aria-pressed="true"]{background:var(--na-bg);border-color:var(--na-border);color:var(--na-primary);font-weight:700}.na-donut-wrap{display:grid;grid-template-columns:148px minmax(0,1fr);align-items:center;gap:14px;flex:1}.na-donut svg{display:block;width:140px;max-width:100%;height:auto;margin:auto}.na-donut-legend{display:grid;grid-template-columns:minmax(0,1fr) auto auto;gap:4px 8px;align-content:center;min-width:0;font-variant-numeric:tabular-nums}.na-donut-legend button{display:grid;grid-column:1/-1;grid-template-columns:subgrid;gap:inherit;text-align:right;width:100%}.na-donut-legend button>span:first-child{display:flex;align-items:center;gap:5px;text-align:left;min-width:0}.na-composition-footer{border-top:1px solid var(--na-border);padding-top:6px;margin-top:6px}.na-composition-footer .na-legend-item,.na-app-chip{background:var(--na-sub);border-color:var(--na-border)}',
	'.na-device-matrix{display:grid;gap:6px}.na-device-row{display:grid;gap:6px;padding:9px 10px;border:1px solid var(--na-border);border-radius:8px;background:var(--na-sub);min-width:0}.na-device-head{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:4px 8px;min-width:0}.na-device-head .na-link{display:flex;align-items:center;flex-wrap:wrap;gap:4px;min-width:0;font-size:12px}.na-device-head .na-pill,.na-app-chip{background:var(--na-bg)}.na-device-meter{display:flex}.na-device-meter>span{min-width:0}.na-app-chip{max-width:100%;text-align:left}.na-app-chip .na-swatch{align-self:center}.na-matrix-footer{display:flex;justify-content:flex-end;margin-top:5px;font-size:11px}.na-timeline{height:68px}.na-timeline-legend{display:flex;gap:3px 9px;flex-wrap:wrap;margin:2px 0 0}.na-timeline-legend .na-meta{display:inline-flex;align-items:center;gap:4px;font-size:10px}.na-domain-heading{border-top:1px solid var(--na-border);margin-top:7px;padding-top:6px}.na-domain-heading .na-title{font-size:12px}.na-root .na-domain{grid-template-columns:minmax(0,1.35fr) 88px auto;gap:8px;padding:5px 6px;line-height:1.2}.na-domain-label{display:flex;align-items:center;gap:5px;min-width:0}.na-root .na-ellipsis{white-space:nowrap;overflow:hidden;text-overflow:ellipsis;min-width:0}.na-domain-label .na-badge{max-width:46%;padding:2px 4px}.na-domain .na-bar-track{height:6px}.na-domain .na-bar-count{white-space:nowrap;text-align:right;font-variant-numeric:tabular-nums}.na-domain-list{display:grid;gap:1px}',
	'.na-root .na-preview .na-table table{min-width:0;table-layout:fixed}.na-root .na-preview .na-table th,.na-root .na-preview .na-table td{padding:5px 7px;white-space:normal;overflow-wrap:anywhere;min-width:0}.na-preview th:nth-child(1){width:13%}.na-preview th:nth-child(4){width:23%}.na-preview th:nth-child(5){width:15%}.na-preview th:nth-child(6){width:12%}.na-preview .na-table tr:nth-child(even){background:var(--na-sub)}',
	'@container (max-width:690px){.na-analytics,.na-analytics.na-analytics-activity{grid-template-columns:minmax(0,1fr)}.na-strip{grid-template-columns:repeat(2,minmax(0,1fr))}}@container (max-width:520px){.na-stages{grid-template-columns:minmax(0,1fr) 24px minmax(0,1fr);row-gap:5px}.na-arrow:nth-child(4){display:none}.na-stage{padding:4px 6px;gap:1px}.na-core-grid{gap:4px;margin-top:5px}.na-core{padding:4px;gap:2px}.na-core strong,.na-stage strong{font-size:11px}.na-core .na-pill-line{gap:2px}.na-core .na-pill{border:0;padding:0;background:none;font-size:9px;line-height:1.2}.na-summary{padding:8px 9px}.na-domain{font-size:11px}.na-root .na-domain{grid-template-columns:minmax(0,1fr) minmax(24px,55px) auto;gap:5px}.na-donut-wrap{grid-template-columns:minmax(0,128px) minmax(0,1fr);gap:8px}}',
	'@container (max-width:480px){.na-preview thead{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)}.na-preview table,.na-preview tbody{display:block}.na-preview tr{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));border-bottom:1px solid var(--na-border)}.na-preview tr:last-child,.na-root .na-preview .na-table td{border-bottom:0}.na-preview td::before{content:attr(data-label);display:block;color:var(--na-muted);font-size:10px}.na-preview td[colspan]{grid-column:1/-1}}@media(prefers-reduced-motion:reduce){.na-arrow .na-flow{animation:none}}',
	'.na-root .na-field input:not([type=checkbox]),.na-root .na-field select{width:100%;max-width:100%}.na-root .na-throughput-legend .na-legend-item{min-height:0}.na-root .na-status{line-height:1.35}.na-overview-card .na-empty{padding:10px}.na-device-head .na-link .na-muted{color:var(--na-muted)}@container (max-width:520px){.na-pipeline-card{padding:7px 10px}.na-pipeline-card .na-chart-head{margin-bottom:4px}.na-stage{padding:3px 6px}.na-core-grid{margin-top:4px}.na-core strong,.na-stage strong{line-height:1.2}}',
	'.na-root .na-link,.na-root .na-tabs [aria-selected="true"],.na-root .na-segmented [aria-pressed="true"]{color:var(--link-color,var(--na-primary))}',
].join('');

var state = {
	data: {},
	root: null,
	configDirty: false,
	rulesDirty: false,
	configRevision: 0,
	rulesRevision: 0,
	filter: '',
	protocol: 'ALL',
	client: '',
	domain: '',
	category: '',
	app: '',
	tab: 'overview',
	composition: 'category',
	plotObserver: null,
	paused: false,
	fileBusy: false,
	cfgDirty: false,
	fileRevision: 0,
	history: [],
	counters: {},
	initializedCounters: false,
	lastTime: 0,
	uptime: 0,
	running: false,
	pending: null,
	ruleSignature: null,
};

function el(tag, attrs, children) {
	attrs = Object.assign({}, attrs);
	['checked', 'selected'].forEach(function (attribute) {
		if (attrs[attribute] === false) delete attrs[attribute];
	});
	return E(
		tag,
		attrs,
		children == null
			? []
			: [].concat(children).map(function (child) {
					return typeof child === 'string'
						? document.createTextNode(child)
						: child;
				}),
	);
}
function svgEl(tag, attrs, children) {
	var node = document.createElementNS('http://www.w3.org/2000/svg', tag);
	Object.keys(attrs || {}).forEach(function (key) {
		if (attrs[key] != null) node.setAttribute(key, text(attrs[key]));
	});
	(children || []).forEach(function (child) {
		node.appendChild(
			typeof child === 'string' ? document.createTextNode(child) : child,
		);
	});
	return node;
}
function svgText(value, attrs) {
	return svgEl('text', attrs, [text(value)]);
}
function text(value) {
	return value === undefined || value === null ? '' : String(value);
}
function n(value) {
	var result = Number(value);
	return isFinite(result) ? result : 0;
}
function num(value) {
	return n(value).toLocaleString();
}
function fixed(value, digits) {
	return n(value).toFixed(digits === undefined ? 1 : digits);
}
function clamp(value, min, max) {
	return Math.max(min, Math.min(max, n(value)));
}
function find(id) {
	return state.root && state.root.querySelector('#' + id);
}
function clear(node) {
	while (node && node.firstChild) node.removeChild(node.firstChild);
}
function setText(id, value) {
	var node = find(id);
	if (node) node.textContent = text(value);
}
function cell(value, cls) {
	return el('td', cls ? { class: cls } : {}, text(value));
}
function badge(value, cls) {
	return el('span', { class: 'na-badge ' + (cls || '') }, text(value));
}
function button(label, action, attrs) {
	return el(
		'button',
		Object.assign({ type: 'button', class: 'na-btn', click: action }, attrs),
		label,
	);
}
function empty(label) {
	return el('div', { class: 'na-empty' }, label);
}
function dhcp(data, ip) {
	var hosts = data.dhcp_hosts || {};
	return Object.prototype.hasOwnProperty.call(hosts, ip) ? text(hosts[ip]) : '';
}
function clientIdentity(data, ip, address) {
	var host = dhcp(data, ip);
	return host
		? el('span', {}, [
				el('span', { class: 'na-pill-line' }, [host, badge(_('DHCP'), 'ok')]),
				el('span', { class: 'na-meta' }, address || ip),
			])
		: el('span', {}, address || ip);
}
function endpoint(ip, port) {
	return port
		? (text(ip).includes(':') ? '[' + ip + ']' : text(ip)) + ':' + port
		: text(ip);
}
function bytes(value) {
	var size = n(value);
	if (size >= 1073741824) return _('%s GiB').format(fixed(size / 1073741824));
	if (size >= 1048576) return _('%s MiB').format(fixed(size / 1048576));
	if (size >= 1024) return _('%s KiB').format(fixed(size / 1024));
	return _('%s B').format(num(size));
}
function appName(item) {
	return item.app_name || _('Regular web / Other');
}
function categoryKey(item) {
	return item.cat_name ? 'cat:' + (n(item.cat_id) || item.cat_name) : 'other';
}
function appKey(item) {
	return item.app_name ? 'app:' + (n(item.app_id) || item.app_name) : 'other';
}
function jumpToStream(key, value, client) {
	['client', 'domain', 'category', 'app', 'filter'].forEach(function (name) {
		state[name] = '';
	});
	state.protocol = 'ALL';
	state[key] = value;
	if (client) state.client = client;
	find('na-search').value = '';
	selectTab('stream', true);
}
function notify(message, type) {
	ui.addNotification(null, el('p', {}, message), type || 'info');
}
function configEdited() {
	state.configDirty = true;
	state.configRevision++;
	setText('na-config-state', _('Unsaved changes'));
}
function rulesEdited() {
	state.rulesDirty = true;
	state.rulesRevision++;
	setText('na-rules-state', _('Unsaved changes'));
}
function deltaCounter(name, current) {
	if (current === null || current === undefined) return 0;
	current = n(current) >>> 0;
	if (!state.initializedCounters || state.counters[name] === undefined) {
		state.counters[name] = current;
		return 0;
	}
	var delta = (current - state.counters[name]) >>> 0;
	state.counters[name] = current;
	return delta;
}
function stats(data) {
	return data.stats || {};
}
function recordSample(data) {
	var values = stats(data);
	var now = Date.now();
	var uptime = n(values.uptime_ms);
	var reset = data.running !== state.running || uptime < state.uptime;
	if (reset) {
		state.counters = {};
		state.initializedCounters = false;
	}
	var elapsed = state.lastTime ? (now - state.lastTime) / 1000 : 0;
	if (!reset && elapsed < 0.5 && state.initializedCounters) return;
	var bytes = 0;
	['gdm_rx_bytes', 'gdm_tx_bytes'].forEach(function (key) {
		var counters = values[key];
		if (!Array.isArray(counters)) counters = counters == null ? [] : [counters];
		counters.forEach(function (counter, index) {
			bytes += deltaCounter(key + index, counter);
		});
	});
	var rx = deltaCounter('rx16_pkts', values.rx16_pkts);
	var dpiPackets = deltaCounter('rx16_crsn_dpi', values.rx16_crsn_dpi);
	var dpi = deltaCounter('dpi_clears_ok', values.dpi_clears_ok);
	var scans = deltaCounter('core4_scans', (data.hdr || {}).core4_scans);
	var divisor = elapsed > 0 && data.running === true ? elapsed : Infinity;
	state.history.push({
		throughput: (bytes * 8) / 1000000 / divisor,
		rx16Rate: rx / divisor,
		dpiPacketRate: dpiPackets / divisor,
		dpiRate: dpi / divisor,
		scanRate: scans / divisor,
		foeBound: n(values.foe_bound_total),
		time: now,
	});
	if (state.history.length > 60) state.history.shift();
	state.history = state.history.filter(function (sample) {
		return now - sample.time <= 120000;
	});
	state.initializedCounters = true;
	state.lastTime = now;
	state.uptime = uptime;
	state.running = data.running;
}
function statusCode(data) {
	return data.available !== true ? 0 : data.running === true ? 2 : 3;
}
function statusBadge(value) {
	value = n(value);
	return el(
		'span',
		{
			class:
				'na-status ' +
				(value === 2 ? 'na-ok' : value === 3 ? 'na-warn' : 'na-err'),
		},
		value === 2 ? _('RUNNING') : value === 3 ? _('STOPPED') : _('UNAVAILABLE'),
	);
}
function protocolLabel(value) {
	var labels = {
		QUIC: _('QUIC'),
		TLS_SNI: _('TLS SNI'),
		TLS_NO_SNI: _('TLS without name'),
		TLS_CERT: _('TLS certificate'),
		QUIC_SNI: _('QUIC SNI'),
		QUIC_INIT: _('QUIC Initial'),
		HTTP_HOST: _('HTTP Host'),
		DNS_QUERY: _('DNS'),
		SAMPLE: _('Packet sample'),
		SIGNATURE: _('Signature'),
		NONE: _('Not decoded'),
	};
	return Object.prototype.hasOwnProperty.call(labels, value)
		? labels[value]
		: _('Unknown');
}
function engine(event) {
	return event.engine || event.l7 || 'NONE';
}
var engines = [
	['TLS_SNI', '#2563eb'],
	['TLS_NO_SNI', '#3b82f6'],
	['TLS_CERT', '#0891b2'],
	['QUIC_SNI', '#7c3aed'],
	['QUIC_INIT', '#5266cb'],
	['HTTP_HOST', '#0d9488'],
	['DNS_QUERY', '#b96b09'],
	['SIGNATURE', '#be4167'],
];
var otherEngines = [
	['SAMPLE', '#64748b'],
	['NONE', '#94a3b8'],
];
var protocolGroups = [
	['TLS_SNI', _('TLS'), ['TLS_SNI', 'TLS_NO_SNI', 'TLS_CERT'], '#2563eb'],
	['QUIC', _('QUIC'), ['QUIC_SNI', 'QUIC_INIT'], '#7c3aed'],
	['HTTP_HOST', _('HTTP'), ['HTTP_HOST'], '#0d9488'],
	['DNS_QUERY', _('DNS'), ['DNS_QUERY'], '#b96b09'],
	['SIGNATURE', _('Signature'), ['SIGNATURE'], '#be4167'],
];
var categoryColors = [
	'#0d9488',
	'#5266cb',
	'#b96b09',
	'#be4167',
	'#2581a7',
	'#7c3aed',
	'#57933f',
	'#64748b',
];
function protocolClass(value) {
	return value === 'QUIC_SNI' || value === 'QUIC_INIT' ? 'quic' : '';
}
function table(headers, rows) {
	if (!rows.length)
		rows = [
			el('tr', {}, [
				el(
					'td',
					{ colspan: headers.length, class: 'na-empty' },
					_('No matching records'),
				),
			]),
		];
	return el('div', { class: 'na-table' }, [
		el('table', {}, [
			el('thead', {}, [
				el(
					'tr',
					{},
					headers.map(function (header) {
						return el('th', {}, header);
					}),
				),
			]),
			el('tbody', {}, rows),
		]),
	]);
}
function option(value, label, selected) {
	return el('option', { value: value, selected: selected }, label);
}
function controlInput(id, label, value, range) {
	return el('label', { class: 'na-field' }, [
		label,
		el('input', {
			id: id,
			type: 'number',
			value: text(value),
			min: range[0],
			max: range[1],
			step: 1,
			required: true,
			input: configEdited,
			change: configEdited,
		}),
	]);
}
function readConfig() {
	return {
		enabled: find('na-enabled').checked ? 1 : 0,
		dpi_mode: n(find('na-dpi').value),
		port_scan_thresh: n(find('na-port').value),
		fanout_thresh: n(find('na-fanout').value),
		flow_flood_thresh: n(find('na-flood').value),
		max_sample_pkts: n(find('na-samples').value),
	};
}
function updateControls(config) {
	if (state.configDirty) return;
	var controls = state.root && state.root.querySelector('.na-controls');
	if (controls && controls.contains(document.activeElement)) return;
	config = config || {};
	var enabled = find('na-enabled');
	if (enabled) enabled.checked = n(config.enabled) === 1;
	[
		['na-dpi', config.dpi_mode],
		['na-port', config.port_scan_thresh],
		['na-fanout', config.fanout_thresh],
		['na-flood', config.flow_flood_thresh],
		['na-samples', config.max_sample_pkts],
	].forEach(function (pair) {
		var node = find(pair[0]);
		if (node && pair[1] !== undefined) node.value = pair[1];
	});
}
function renderStatus(data) {
	var node = find('na-status');
	if (node) {
		clear(node);
		node.appendChild(statusBadge(statusCode(data)));
	}
	var button = find('na-toggle');
	if (button) {
		button.textContent =
			data.running === true ? _('Stop Auditor') : _('Start Auditor');
		button.classList.toggle('na-btn-primary', data.running !== true);
	}
	setText(
		'na-connection',
		state.paused
			? _('Refresh paused')
			: data.running === true
				? _('2s')
				: _('Waiting for auditor'),
	);
}

function coreDot(status) {
	return el('span', {
		class: 'na-core-dot' + (n(status) === 2 ? ' na-running' : ''),
		'aria-hidden': 'true',
	});
}

function coreStatus(data, status) {
	return n(status) === 2
		? _('RUNNING')
		: data.available
			? _('STOPPED')
			: _('UNAVAILABLE');
}

function renderPipeline(data) {
	var node = find('na-pipeline'),
		values = stats(data),
		header = data.hdr || {};
	var telemetry = data.telemetry || {},
		latest = state.history[state.history.length - 1] || {};
	var highestRisk = (data.clients || []).reduce(function (maximum, client) {
		return Math.max(maximum, n(client.risk_score));
	}, 0);
	var decoded =
		n(values.l7_tls) + n(values.l7_http) + n(values.l7_quic) + n(values.l7_dns);
	var rings = [256, 128].map(function (size, index) {
		var used =
			n(values['rx16_q' + index + '_dma']) -
			n(values['rx16_q' + index + '_cpu']);
		return [((used % size) + size) % size, size];
	});
	var stages = [
		[_('GDM1–4 Hardware Ports'), _('%s Mbps').format(fixed(latest.throughput))],
		[
			_('PPE Hardware Flow Table'),
			_('%s bound · v4 %s / v6 %s').format(
				num(values.foe_bound_total),
				num(values.foe_v4_bound),
				num(values.foe_v6_bound),
			),
		],
		[
			_('PCE Bypass Copy · CRSN 0x1b'),
			_('%s pkt/s').format(fixed(latest.dpiPacketRate)) +
				' · ' +
				_('Residual: %s').format(num(values.foe_dpi_marked)),
		],
		[
			_('QDMA0/1 RX16 Exclusive Ring'),
			'Q0 ' +
				rings[0].join('/') +
				' · Q1 ' +
				rings[1].join('/') +
				' · ' +
				_('0 IRQ'),
		],
	];
	var stageStrip = el('div', { class: 'na-stages' });
	stages.forEach(function (stage, index) {
		if (index)
			stageStrip.appendChild(
				svgEl(
					'svg',
					{
						class: 'na-arrow' + (data.running === true ? ' na-running' : ''),
						viewBox: '0 0 24 12',
						'aria-hidden': 'true',
					},
					[
						svgEl('path', { class: 'na-flow', d: 'M1 6H21' }),
						svgEl('path', { d: 'M17 2L22 6L17 10' }),
					],
				),
			);
		stageStrip.appendChild(
			el('div', { class: 'na-stage' }, [
				el('strong', {}, stage[0]),
				el('span', { class: 'na-muted' }, stage[1]),
				index === 3
					? el(
							'div',
							{ class: 'na-ring-meters', 'aria-hidden': 'true' },
							rings.map(function (ring) {
								return progressBar(ring[0] / ring[1]);
							}),
						)
					: null,
			]),
		);
	});
	var cores = [
		[
			_('Core 4 · FOE + OAF/risk engine'),
			header.core4_state,
			[
				_('%s scans/s').format(fixed(latest.scanRate)),
				_('%s clients').format(num(values.active_clients)),
				_('%s alerts').format(num(values.alerts_total)),
			],
		],
		[
			_('Core 5 · L7 + QUIC dual-core worker'),
			header.core5_state,
			[
				_('%s packets').format(num(values.rx16_pkts)),
				_('%s L7').format(num(decoded)),
				_('%s clears').format(num(values.dpi_clears_ok)),
			],
		],
		[
			_('OAF/risk engine + telemetry · runs on Core 4'),
			telemetry.state,
			[
				_('%s classified').format(num((data.oaf || {}).classified_events)),
				_('%s rule hits').format(num(telemetry.rule_hits_total)),
				_('Risk %s').format(num(highestRisk)),
			],
			_('Active rules') + ': ' + num(telemetry.rules_active),
		],
	];
	clear(node);
	node.appendChild(stageStrip);
	node.appendChild(
		el(
			'div',
			{ class: 'na-core-grid' },
			cores.map(function (core) {
				return el('div', { class: 'na-core', title: core[3] }, [
					el('strong', { title: coreStatus(data, core[1]) }, [
						coreDot(core[1]),
						core[0],
					]),
					el(
						'div',
						{ class: 'na-pill-line' },
						core[2].map(function (metric) {
							return el('span', { class: 'na-pill' }, metric);
						}),
					),
				]);
			}),
		),
	);
}

function progressBar(proportion) {
	return el('span', { class: 'na-bar-track' }, [
		el('span', {
			class: 'na-bar-fill',
			style: 'width:' + clamp(proportion * 100, 0, 100) + '%',
		}),
	]);
}

function chartPath(points) {
	if (!points.length) return '';
	var path = 'M ' + points[0][0] + ' ' + points[0][1];
	for (var index = 1; index < points.length; index++) {
		var previous = points[index - 1],
			current = points[index],
			middle = (previous[0] + current[0]) / 2;
		path +=
			' C ' +
			middle +
			' ' +
			previous[1] +
			' ' +
			middle +
			' ' +
			current[1] +
			' ' +
			current[0] +
			' ' +
			current[1];
	}
	return path;
}
function renderCharts() {
	var node = find('na-throughput-chart'),
		history = state.history;
	if (!history.length) return;
	var latest = history[history.length - 1],
		width = node.clientWidth || 560;
	var height = 175,
		left = 40,
		right = width - 36;
	var svg = svgEl('svg', {
		viewBox: '0 0 ' + width + ' ' + height,
		height: height,
		role: 'img',
		'aria-label': _('Real-time throughput and bypass sampling trend'),
	});
	var series = [
		[
			'throughput',
			'#3979ed',
			_('Hardware forwarding throughput'),
			_('%s Mbps'),
		],
		['rx16Rate', '#9465eb', _('RX16 bypass sampling'), _('%s pkt/s')],
		['dpiRate', '#0d9488', _('DPI auto-clear rate'), _('%s /s')],
		['foeBound', '#d97706', _('PPE bound flows'), '%s'],
	];
	var peak = Math.max.apply(
		null,
		history.map(function (item) {
			return item.throughput;
		}),
	);
	var rateMax = history.reduce(function (maximum, item) {
		return Math.max(maximum, item.rx16Rate, item.dpiRate);
	}, 1);
	var flowMax = history.reduce(function (maximum, item) {
		return Math.max(maximum, item.foeBound);
	}, 1);
	var upper = [15, 72],
		lower = [95, 154],
		throughputMax = Math.max(0.1, peak);
	function grid(bounds, maximum, unit, rightMaximum) {
		var digits = rightMaximum ? (maximum >= 10 ? 0 : 1) : 2;
		svg.appendChild(
			svgText(unit, { x: left, y: bounds[0] - 4, class: 'na-chart-text' }),
		);
		if (rightMaximum)
			svg.appendChild(
				svgText(_('Flows'), {
					x: right,
					y: bounds[0] - 4,
					class: 'na-chart-text',
					'text-anchor': 'end',
				}),
			);
		[0, 0.5, 1].forEach(function (ratio) {
			var y = bounds[1] - ratio * (bounds[1] - bounds[0]);
			svg.appendChild(
				svgEl('line', {
					x1: left,
					x2: right,
					y1: y,
					y2: y,
					class: 'na-chart-grid',
				}),
			);
			svg.appendChild(
				svgText(fixed(maximum * ratio, digits), {
					x: left - 5,
					y: y + 3,
					class: 'na-chart-text',
					'text-anchor': 'end',
				}),
			);
			if (rightMaximum && (ratio !== 0.5 || rightMaximum % 2 === 0))
				svg.appendChild(
					svgText(fixed(rightMaximum * ratio, 0), {
						x: right + 4,
						y: y + 3,
						class: 'na-chart-text',
					}),
				);
		});
	}
	grid(upper, throughputMax, _('Mbps'));
	grid(lower, rateMax, _('Packets/s'), flowMax);
	series.forEach(function (item, index) {
		var bounds = index ? lower : upper;
		var maximum = !index ? throughputMax : index === 3 ? flowMax : rateMax;
		var points = history.map(function (sample) {
			return [
				right -
					(right - left) * clamp((latest.time - sample.time) / 120000, 0, 1),
				bounds[1] -
					(bounds[1] - bounds[0]) * clamp(sample[item[0]] / maximum, 0, 1),
			];
		});
		var path = chartPath(points),
			end = points[points.length - 1];
		if (index < 2)
			svg.appendChild(
				svgEl('path', {
					d:
						path +
						' L ' +
						end[0] +
						' ' +
						bounds[1] +
						' H ' +
						points[0][0] +
						' Z',
					fill: item[1],
					'fill-opacity': '.14',
				}),
			);
		svg.appendChild(
			svgEl('path', { d: path, class: 'na-chart-line', stroke: item[1] }),
		);
		svg.appendChild(
			svgEl('circle', { cx: end[0], cy: end[1], r: 2.4, fill: item[1] }),
		);
	});
	[_('−120s'), _('−60s'), _('Now')].forEach(function (label, index) {
		svg.appendChild(
			svgText(label, {
				x: left + ((right - left) * index) / 2,
				y: 170,
				class: 'na-chart-text',
				'text-anchor': ['start', 'middle', 'end'][index],
			}),
		);
	});
	clear(node);
	node.appendChild(svg);
	find('na-throughput-kpis').replaceChildren(
		...[
			[_('Current'), latest.throughput],
			[_('Peak'), peak],
		].map(function (item) {
			return el('span', { class: 'na-kpi' }, [
				item[0],
				el('strong', {}, _('%s Mbps').format(fixed(item[1]))),
			]);
		}),
	);
	var legend = find('na-throughput-legend');
	clear(legend);
	series.forEach(function (item, index) {
		legend.appendChild(
			el('span', { class: 'na-legend-item' }, [
				swatch(item[1]),
				item[2] +
					' ' +
					(index === 3
						? num(latest[item[0]])
						: item[3].format(fixed(latest[item[0]]))),
			]),
		);
	});
}

function observePlots() {
	if (state.plotObserver) state.plotObserver.disconnect();
	state.plotObserver = new ResizeObserver(function (entries) {
		entries.forEach(function (entry) {
			if (!entry.contentRect.width || state.tab !== 'overview') return;
			if (entry.target.id === 'na-throughput-chart') renderCharts();
			else renderTimeline(state.data);
		});
	});
	['na-throughput-chart', 'na-timeline'].forEach(function (id) {
		state.plotObserver.observe(find(id));
	});
}

function swatch(color) {
	return el('span', {
		class: 'na-swatch',
		style: 'background:' + color,
		'aria-hidden': 'true',
	});
}

function protocolMatches(event, protocol) {
	var key = engine(event);
	return (
		key === protocol ||
		(protocol === 'QUIC' && (key === 'QUIC_SNI' || key === 'QUIC_INIT'))
	);
}

function categoryColor(key) {
	if (key === 'other') return '#64748b';
	var index = 0;
	for (var offset = 0; offset < key.length; offset++)
		index = (index * 31 + key.charCodeAt(offset)) % (categoryColors.length - 1);
	return categoryColors[index];
}

function renderComposition(data) {
	var events = data.events || [];
	var protocols = protocolGroups.map(function (group) {
		return {
			label: group[1],
			color: group[3],
			hits: events.filter(function (event) {
				return group[2].includes(engine(event));
			}).length,
			action: function () {
				jumpToStream('protocol', group[0]);
			},
		};
	});
	var categories = state.composition === 'category';
	var items = categories
		? categoryRows(data)
				.map(function (item) {
					var key = categoryKey(item);
					return {
						label: item.name,
						hits: n(item.hits),
						bytes: item.bytes,
						color: categoryColor(key),
						action: function () {
							jumpToStream('category', key);
						},
					};
				})
				.filter(function (item) {
					return item.hits > 0;
				})
		: engines
				.concat(otherEngines)
				.map(function (item) {
					return {
						label: protocolLabel(item[0]),
						color: item[1],
						hits: events.filter(function (event) {
							return engine(event) === item[0];
						}).length,
						action: function () {
							jumpToStream('protocol', item[0]);
						},
					};
				})
				.filter(function (item) {
					return item.hits > 0;
				});
	var chart = find('na-donut'),
		legend = find('na-donut-legend'),
		footer = find('na-protocol-footer');
	var signature = JSON.stringify([state.composition, items]);
	if (
		chart.dataset.signature !== signature &&
		!legend.contains(document.activeElement)
	) {
		chart.dataset.signature = signature;
		var svg = svgEl('svg', {
			viewBox: '0 0 140 140',
			role: 'img',
			'aria-label': categories
				? _('OAF category distribution')
				: _('L7 protocol distribution'),
		});
		var total = items.reduce(function (sum, item) {
			return sum + item.hits;
		}, 0);
		var totalBytes = items.reduce(function (sum, item) {
			return sum + n(item.bytes);
		}, 0);
		var circumference = 2 * Math.PI * 56,
			offset = 0;
		var ring = { cx: 70, cy: 70, r: 56, 'stroke-width': 15, fill: 'none' };
		svg.appendChild(
			svgEl('circle', Object.assign({ stroke: 'var(--na-border)' }, ring)),
		);
		clear(legend);
		items.forEach(function (item) {
			if (item.hits) {
				var length = (item.hits / total) * circumference;
				svg.appendChild(
					svgEl(
						'circle',
						Object.assign(
							{
								stroke: item.color,
								'stroke-dasharray':
									length + ' ' + Math.max(0, circumference - length),
								'stroke-dashoffset': -offset,
								transform: 'rotate(-90 70 70)',
							},
							ring,
						),
						[
							svgEl('title', {}, [
								item.label +
									' · ' +
									num(item.hits) +
									' · ' +
									share(item.hits, total),
							]),
						],
					),
				);
				offset += length;
			}
			legend.appendChild(
				button(
					[
						el('span', {}, [swatch(item.color), el('span', {}, item.label)]),
						el('span', {}, num(item.hits)),
						el('span', { class: 'na-muted' }, share(item.hits, total)),
					],
					item.action,
					{
						class: 'na-legend-item',
						title:
							item.bytes == null
								? undefined
								: bytes(item.bytes) + ' · ' + share(item.bytes, totalBytes),
					},
				),
			);
		});
		if (!items.length)
			legend.appendChild(
				el('span', { class: 'na-muted' }, _('No matching records')),
			);
		svg.appendChild(
			svgText(num(total), {
				x: 70,
				y: 70,
				class: 'na-donut-center',
				'text-anchor': 'middle',
			}),
		);
		svg.appendChild(
			svgText(_('Events'), {
				x: 70,
				y: 87,
				class: 'na-donut-caption',
				'text-anchor': 'middle',
			}),
		);
		clear(chart);
		chart.appendChild(svg);
	}
	find('na-category-prompt').hidden =
		!categories || (data.oaf || {}).loaded === true;
	['category', 'protocol'].forEach(function (mode) {
		find('na-composition-' + mode).setAttribute(
			'aria-pressed',
			String(state.composition === mode),
		);
	});
	var footerSignature = JSON.stringify(protocols);
	if (
		footer.dataset.signature === footerSignature ||
		footer.contains(document.activeElement)
	)
		return;
	footer.dataset.signature = footerSignature;
	clear(footer);
	protocols.forEach(function (item) {
		footer.appendChild(
			button(
				[swatch(item.color), item.label + ' ' + num(item.hits)],
				item.action,
				{ class: 'na-legend-item' },
			),
		);
	});
}

function isClientIp(ip) {
	if (!ip) return false;
	var v = String(ip).toLowerCase();
	if (v === '::1' || v === '::' || v === '0.0.0.0' || v.indexOf('127.') === 0)
		return false;
	if (v.indexOf('fe80:') === 0 || v.indexOf('ff') === 0)
		return false;
	return true;
}

function renderDeviceMatrix(data) {
	var target = find('na-device-matrix'),
		devices = new Map();
	function device(ip) {
		if (!devices.has(ip))
			devices.set(ip, {
				ip: ip,
				host: dhcp(data, ip),
				risk: 0,
				flows: 0,
				total: 0,
				apps: new Map(),
			});
		return devices.get(ip);
	}
	(data.clients || []).forEach(function (client) {
		if (!client.ip) return;
		var item = device(client.ip);
		item.flows = n(client.active_flows);
		item.risk = n(client.risk_score);
	});
	function add(ip, entry, hits) {
		var app = Boolean(entry.app_name),
			key = app ? appKey(entry) : categoryKey(entry);
		var item = device(ip);
		if (!item.apps.has(key))
			item.apps.set(key, {
				filter: app ? 'app' : 'category',
				key: key,
				color: categoryColor(categoryKey(entry)),
				label: entry.app_name || entry.cat_name || _('Regular web / Other'),
				hits: 0,
			});
		item.apps.get(key).hits += hits;
		item.total += hits;
	}
	var covered = new Set();
	(data.sankey_edges || []).forEach(function (edge) {
		if (!edge.client_ip || n(edge.hits) <= 0) return;
		covered.add(edge.client_ip);
		add(edge.client_ip, edge, n(edge.hits));
	});
	(data.events || []).forEach(function (event) {
		if (isClientIp(event.src_ip) && !covered.has(event.src_ip)) add(event.src_ip, event, 1);
	});
	var visible = Array.from(devices.values())
		.sort(function (first, second) {
			return (
				(second.total || second.flows) - (first.total || first.flows) ||
				second.flows - first.flows
			);
		})
		.slice(0, 8)
		.map(function (item) {
			item.apps = Array.from(item.apps.values()).sort(function (first, second) {
				return second.hits - first.hits;
			});
			return item;
		});
	var signature = JSON.stringify(visible);
	if (
		target.dataset.signature === signature ||
		target.contains(document.activeElement) ||
		(target.dataset.signature && target.matches(':hover'))
	)
		return;
	target.dataset.signature = signature;
	clear(target);
	if (!visible.length) target.appendChild(empty(_('No client flows yet')));
	visible.forEach(function (item) {
		var meter = el(
			'div',
			{ class: 'na-bar-track na-device-meter' },
			item.apps.map(function (app) {
				return el('span', {
					title:
						app.label +
						' · ' +
						num(app.hits) +
						' · ' +
						share(app.hits, item.total),
					style:
						'width:' +
						(app.hits / item.total) * 100 +
						'%;background:' +
						app.color,
				});
			}),
		);
		var chips = el(
			'div',
			{ class: 'na-pill-line' },
			item.apps.map(function (app) {
				return button(
					[swatch(app.color), el('span', {}, app.label + ' ' + num(app.hits))],
					function () {
						jumpToStream(app.filter, app.key, item.ip);
					},
					{ class: 'na-legend-item na-app-chip' },
				);
			}),
		);
		var risk = item.risk >= 70 ? 'err' : item.risk >= 30 ? 'warn' : 'ok';
		var count = item.total
			? _('%s events').format(num(item.total))
			: _('%s flows').format(num(item.flows));
		target.appendChild(
			el('article', { class: 'na-device-row' }, [
				el('div', { class: 'na-device-head' }, [
					button(
						[
							el('strong', {}, item.host || item.ip),
							item.host ? badge(_('DHCP'), 'ok') : null,
							item.host ? el('span', { class: 'na-muted' }, item.ip) : null,
						],
						function () {
							jumpToStream('client', item.ip);
						},
						{ class: 'na-link' },
					),
					el('span', { class: 'na-pill' }, [
						count,
						badge(_('Risk %s').format(num(item.risk)), risk),
					]),
				]),
				item.total
					? meter
					: el('span', { class: 'na-muted' }, _('No matching records')),
				item.total ? chips : null,
			]),
		);
	});
}

function renderTimeline(data) {
	var node = find('na-timeline'),
		events = data.events || [],
		count = 24,
		duration = 96000;
	var latest = events.reduce(
		function (maximum, event) {
			return Math.max(maximum, n(event.ts_ms));
		},
		n(stats(data).uptime_ms),
	);
	var buckets = Array.from({ length: count }, function () {
		return new Map();
	});
	var hasEvents = false;
	events.forEach(function (event) {
		var age = latest - n(event.ts_ms),
			key = engine(event);
		if (
			event.ts_ms != null &&
			age < duration &&
			engines.some(function (item) {
				return item[0] === key;
			})
		) {
			countKey(buckets[count - 1 - Math.floor(age / (duration / count))], key);
			hasEvents = true;
		}
	});
	var maximum = buckets.reduce(function (limit, bucket) {
		var total = 0;
		bucket.forEach(function (hits) {
			total += hits;
		});
		return Math.max(limit, total);
	}, 1);
	var width = node.clientWidth || 430,
		height = 68,
		left = 22,
		right = width - 1,
		bottom = 48;
	var slot = (right - left) / count,
		bar = Math.min(14, slot * 0.65);
	var svg = svgEl('svg', {
		viewBox: '0 0 ' + width + ' ' + height,
		height: height,
		role: 'img',
		'aria-label': _('Stacked event timeline'),
	});
	[8, 28, bottom].forEach(function (y) {
		svg.appendChild(
			svgEl('line', {
				x1: left,
				x2: right,
				y1: y,
				y2: y,
				class: 'na-chart-grid',
			}),
		);
	});
	if (hasEvents)
		svg.appendChild(
			svgText(num(maximum), {
				x: left - 4,
				y: 11,
				'text-anchor': 'end',
				class: 'na-chart-text',
			}),
		);
	else
		svg.appendChild(
			svgText(_('No recent events'), {
				x: width / 2,
				y: 25,
				'text-anchor': 'middle',
				class: 'na-chart-text',
			}),
		);
	buckets.forEach(function (bucket, index) {
		var y = bottom;
		engines.forEach(function (item) {
			var hits = bucket.get(item[0]);
			if (!hits) return;
			var size = (hits * 40) / maximum;
			y -= size;
			svg.appendChild(
				svgEl(
					'rect',
					{
						x: left + index * slot + (slot - bar) / 2,
						y: y,
						width: bar,
						height: size,
						fill: item[1],
					},
					[svgEl('title', {}, [protocolLabel(item[0]) + ' · ' + num(hits)])],
				),
			);
		});
	});
	[90, 60, 30, 0].forEach(function (age) {
		svg.appendChild(
			svgText(age ? _('−%s s').format(age) : _('Now'), {
				x: right - ((right - left) * age) / (duration / 1000),
				y: 63,
				'text-anchor': age ? 'middle' : 'end',
				class: 'na-chart-text',
			}),
		);
	});
	clear(node);
	node.appendChild(svg);
}
function renderDomains(data) {
	var node = find('na-domains');
	if (!node) return;
	var aggregate = Object.create(null);
	(data.events || []).forEach(function (event) {
		if (
			!event.host ||
			event.l7 === 'QUIC_INIT' ||
			event.l7 === 'SAMPLE' ||
			event.l7 === 'NONE'
		)
			return;
		var host = text(event.host);
		if (!aggregate[host])
			aggregate[host] = {
				count: 0,
				protocols: new Map(),
				apps: new Map(),
				clients: new Set(),
			};
		aggregate[host].count++;
		aggregate[host].clients.add(event.src_ip);
		countKey(aggregate[host].protocols, engine(event));
		if (event.app_name) countKey(aggregate[host].apps, event.app_name);
	});
	var hosts = Object.keys(aggregate)
		.sort(function (a, b) {
			return aggregate[b].count - aggregate[a].count;
		})
		.slice(0, 6);
	var signature = JSON.stringify(
		hosts.map(function (host) {
			var entry = aggregate[host];
			return [
				host,
				entry.count,
				entry.clients.size,
				leading(entry.apps),
				leading(entry.protocols),
			];
		}),
	);
	if (
		node.dataset.signature === signature ||
		node.contains(document.activeElement)
	)
		return;
	node.dataset.signature = signature;
	clear(node);
	if (!hosts.length) {
		node.appendChild(
			el('div', { class: 'na-empty' }, _('No domains decoded yet')),
		);
		return;
	}
	var maximum = aggregate[hosts[0]].count;
	hosts.forEach(function (host) {
		var entry = aggregate[host],
			app = leading(entry.apps),
			dominant = leading(entry.protocols);
		var label = app || protocolLabel(dominant);
		node.appendChild(
			button(
				[
					el('span', { class: 'na-domain-label' }, [
						el('span', { class: 'na-bar-host na-ellipsis', title: host }, host),
						el(
							'span',
							{
								class:
									'na-badge na-ellipsis ' +
									(app ? 'na-app' : protocolClass(dominant)),
								title: label,
							},
							label,
						),
					]),
					progressBar(entry.count / maximum),
					el(
						'span',
						{ class: 'na-bar-count' },
						_('%s hits · %s devices').format(
							num(entry.count),
							num(entry.clients.size),
						),
					),
				],
				function () {
					jumpToStream('domain', host);
				},
				{ class: 'na-bar-row na-domain', title: host },
			),
		);
	});
}
function renderAnalytics(data) {
	renderCharts();
	renderComposition(data);
	renderDomains(data);
	renderDeviceMatrix(data);
	renderTimeline(data);
}
function countKey(map, key) {
	map.set(key, (map.get(key) || 0) + 1);
}
function leading(map) {
	return Array.from(map.keys()).sort(function (first, second) {
		return map.get(second) - map.get(first);
	})[0];
}
function share(hits, total) {
	return fixed(total ? (n(hits) * 100) / total : 0) + '%';
}
function categoryRows(data) {
	var rows = (data.categories || []).map(function (category) {
		return Object.assign({}, category, { cat_name: category.name });
	});
	if ((data.oaf || {}).loaded || (data.events || []).length) {
		var unclassified = (data.events || []).filter(function (event) {
			return !event.cat_name;
		});
		rows.push({
			name: _('Regular web / Other'),
			hits: (data.oaf || {}).loaded
				? n(data.oaf.unclassified_events)
				: unclassified.length,
			bytes: null,
		});
	}
	return rows.sort(function (first, second) {
		return n(second.hits) - n(first.hits);
	});
}
function renderRankings(data) {
	var categories = categoryRows(data),
		oaf = data.oaf || {};
	var total = categories.reduce(function (sum, item) {
		return sum + n(item.hits);
	}, 0);
	function shareCell(hits, denominator) {
		var ratio = share(hits, denominator);
		return el('td', {}, [
			el('span', { class: 'na-bar-track na-share' }, [
				el('span', { class: 'na-bar-fill', style: 'width:' + ratio }),
			]),
			ratio,
		]);
	}
	var catNode = find('na-category-table'),
		appNode = find('na-app-table');
	clear(catNode);
	clear(appNode);
	catNode.appendChild(
		table(
			[_('Category'), _('Event hits'), _('Estimated traffic'), _('Share')],
			categories.map(function (item) {
				return el('tr', {}, [
					el('td', {}, [
						button(
							item.name,
							function () {
								jumpToStream('category', categoryKey(item));
							},
							{ class: 'na-link' },
						),
					]),
					cell(num(item.hits)),
					cell(item.bytes == null ? '—' : bytes(item.bytes)),
					shareCell(item.hits, total),
				]);
			}),
		),
	);
	appNode.appendChild(
		table(
			[
				_('Application'),
				_('Category'),
				_('Application ID'),
				_('Event hits'),
				_('Estimated traffic'),
				_('Share'),
			],
			(data.top_apps || []).map(function (item) {
				return el('tr', {}, [
					el('td', {}, [
						button(
							item.name,
							function () {
								jumpToStream(
									'app',
									appKey({ app_name: item.name, app_id: item.app_id }),
								);
							},
							{ class: 'na-link' },
						),
					]),
					cell(item.cat_name),
					cell(item.app_id),
					cell(num(item.hits)),
					cell(bytes(item.bytes)),
					shareCell(item.hits, oaf.classified_events),
				]);
			}),
		),
	);
}
function eventMatches(event) {
	var hay = [
		event.src_ip,
		event.dst_ip,
		event.host,
		event.app_name,
		event.cat_name,
		dhcp(state.data, event.src_ip),
	]
		.join(' ')
		.toLowerCase();
	return (
		(!state.filter || hay.includes(state.filter.trim().toLowerCase())) &&
		(!state.client || text(event.src_ip) === state.client) &&
		(!state.domain || text(event.host) === state.domain) &&
		(!state.category || categoryKey(event) === state.category) &&
		(!state.app || appKey(event) === state.app) &&
		(state.protocol === 'ALL' || protocolMatches(event, state.protocol))
	);
}
function sortedEvents(data) {
	return (data.events || []).slice().sort(function (first, second) {
		return n(second.seq) - n(first.seq);
	});
}
function categoryOptions(data) {
	var options = new Map();
	categoryRows(data).forEach(function (item) {
		options.set(categoryKey(item), item.name);
	});
	(data.events || []).forEach(function (item) {
		if (item.cat_name) options.set(categoryKey(item), item.cat_name);
	});
	return options;
}
function updateFilterSelect(select, options, value, allLabel) {
	var signature = JSON.stringify(Array.from(options));
	if (select.dataset.signature !== signature) {
		clear(select);
		select.appendChild(option('', allLabel));
		options.forEach(function (label, key) {
			select.appendChild(option(key, label));
		});
		select.dataset.signature = signature;
	}
	select.value = value;
}
function renderFilters() {
	var node = find('na-filters');
	if (!node) return;
	clear(node);
	var filters = [];
	if (state.client)
		filters.push([
			_('Client'),
			dhcp(state.data, state.client) || state.client,
			'client',
		]);
	if (state.domain) filters.push([_('Domain'), state.domain, 'domain']);
	if (state.protocol !== 'ALL')
		filters.push([_('Protocol'), protocolLabel(state.protocol), 'protocol']);
	var protocol = find('na-protocol');
	if (protocol) protocol.value = state.protocol;
	var categories = categoryOptions(state.data);
	if (state.category)
		filters.push([
			_('Category'),
			categories.get(state.category) || state.category,
			'category',
		]);
	if (state.app) {
		var app = (state.data.events || []).find(function (event) {
			return appKey(event) === state.app;
		});
		var ranked = (state.data.top_apps || []).find(function (item) {
			return 'app:' + (n(item.app_id) || item.name) === state.app;
		});
		filters.push([
			_('Application'),
			app ? appName(app) : ranked ? ranked.name : state.app,
			'app',
		]);
	}
	if (state.category && !categories.has(state.category))
		categories.set(state.category, state.category);
	updateFilterSelect(
		find('na-category'),
		categories,
		state.category,
		_('All categories'),
	);
	var ips = new Set(
		(state.data.clients || []).map(function (item) {
			return item.ip;
		}),
	);
	(state.data.events || []).forEach(function (event) {
		if (isClientIp(event.src_ip)) ips.add(event.src_ip);
	});
	if (state.client) ips.add(state.client);
	var clients = new Map(
		Array.from(ips)
			.sort()
			.map(function (ip) {
				var host = dhcp(state.data, ip);
				return [ip, host ? host + ' (' + ip + ')' : ip];
			}),
	);
	updateFilterSelect(
		find('na-client-filter'),
		clients,
		state.client,
		_('All clients'),
	);
	filters.forEach(function (item) {
		var chip = el('span', { class: 'na-filter-chip' }, [
			item[0] + ': ' + item[1],
			el('button', { type: 'button', 'aria-label': _('Clear filter') }, '×'),
		]);
		chip.querySelector('button').addEventListener('click', function () {
			state[item[2]] = item[2] === 'protocol' ? 'ALL' : '';
			renderEvents(state.data);
		});
		node.appendChild(chip);
	});
}
function eventTime(data, event) {
	if (event.ts_ms == null || !stats(data).uptime_ms) return '—';
	return new Date(
		state.lastTime - Math.max(0, n(stats(data).uptime_ms) - n(event.ts_ms)),
	).toLocaleTimeString();
}
/* First-packet events (qdma 2) have no hardware FOE entry, so the RX16
 * DPI clearing state does not apply to them. */
function eventDpiLabel(event) {
	return event.qdma === 2 ? _('首包通道') : eventDpiHardwareLabel(event);
}

function eventDpiHardwareLabel(event) {
	return event.dpi_cleared ? _('DPI cleared') : _('DPI pending');
}

/* ALPN, the User-Agent family and the handshake fingerprint that Core 5
 * reports next to the name of a flow. */
function eventHints(event) {
	var hints = [];
	if (event.alpn) hints.push(_('ALPN') + ' ' + event.alpn);
	if (event.user_agent) hints.push(_('User-Agent') + ' ' + event.user_agent);
	if (event.tls_fp) hints.push(_('Fingerprint') + ' ' + event.tls_fp);
	return hints;
}


/* Contents of the domain cell: a flat list, because el() expands its
 * children one level only. */
function eventDestination(event, destination) {
	var hints = eventHints(event);
	var children = event.host
		? [event.host, el('small', { class: 'na-meta' }, destination)]
		: [destination];
	if (hints.length)
		children.push(
			el('div', { class: 'na-pill-line' }, hints.map(function (hint) {
				return badge(hint);
			})),
		);
	return children;
}

function eventEngineLabel(event) {
	return event.sni_decrypted && engine(event) === 'QUIC_SNI'
		? _('QUIC SNI · decrypted')
		: protocolLabel(engine(event));
}
function eventHeaders(preview) {
	return [
		_('Time / Sequence'),
		preview ? _('LAN client (DHCP)') : _('LAN client'),
		_('Application / Category'),
		_('Domain / Address'),
		_('Detection engine'),
		_('DPI state'),
	];
}
function renderEvents(data, preview) {
	var node = find(preview ? 'na-preview' : 'na-events');
	if (!node) return;
	if (!preview) renderFilters();
	var records = sortedEvents(data);
	var headers = eventHeaders(preview);
	var rows = (preview ? records.slice(0, 8) : records.filter(eventMatches)).map(
		function (event) {
			var identity = clientIdentity(
				data,
				event.src_ip,
				endpoint(event.src_ip, event.src_port),
			);
			var destination = endpoint(event.dst_ip, event.dst_port);
			return el('tr', {}, [
				el('td', {}, [
					eventTime(data, event),
					el('small', { class: 'na-meta' }, '#' + text(event.seq)),
				]),
				el('td', { class: 'na-host' }, [identity]),
				el('td', { class: 'na-host' }, [
					el('span', { class: 'na-pill-line' }, [
						badge(appName(event), event.app_name ? 'na-app' : ''),
						event.cat_name ? badge(event.cat_name, 'na-category') : null,
					]),
				]),
				el('td', { class: 'na-host' }, eventDestination(event, destination)),
				el('td', {}, [
					badge(eventEngineLabel(event), protocolClass(engine(event))),
				]),
				el('td', {}, [
					badge(
						eventDpiLabel(event),
						event.qdma === 2 ? 'ok' : event.dpi_cleared ? 'ok' : 'warn',
					),
				]),
			]);
		},
	);
	if (preview)
		rows.forEach(function (row) {
			Array.from(row.cells).forEach(function (cell, index) {
				cell.dataset.label = headers[index];
			});
		});
	var left = node.firstChild ? node.firstChild.scrollLeft : 0;
	var body = table(headers, rows);
	clear(node);
	node.appendChild(body);
	body.scrollLeft = left;
}
function saveDownload(filename, blob) {
	var url = URL.createObjectURL(blob);
	var link = el('a', { href: url, download: filename });
	document.body.appendChild(link);
	link.click();
	link.remove();
	window.setTimeout(function () {
		URL.revokeObjectURL(url);
	}, 1000);
}
function exportCsv() {
	function csvCell(value) {
		var literal = text(value);
		if (/^[\x00-\x20]*[=+@-]|^[\t\r\n]/.test(literal)) literal = "'" + literal;
		return '"' + literal.replace(/"/g, '""') + '"';
	}
	var lines = [
		[
			_('Time'),
			_('Sequence'),
			_('DHCP hostname'),
			_('Client'),
			_('Application'),
			_('Category'),
			_('Domain'),
			_('Destination'),
			_('Detection engine'),
			_('DPI state'),
			_('ALPN'),
			_('User-Agent'),
			_('Fingerprint'),
		],
	];
	sortedEvents(state.data)
		.filter(eventMatches)
		.forEach(function (event) {
			lines.push([
				eventTime(state.data, event),
				event.seq,
				dhcp(state.data, event.src_ip),
				endpoint(event.src_ip, event.src_port),
				appName(event),
				event.cat_name,
				event.host,
				endpoint(event.dst_ip, event.dst_port),
				eventEngineLabel(event),
				eventDpiLabel(event),
				event.alpn || '',
				event.user_agent || '',
				event.tls_fp || '',
			]);
		});
	saveDownload(
		'npu-audit-' + new Date().toISOString().slice(0, 10) + '.csv',
		new Blob(
			[
				'\uFEFF',
				lines
					.map(function (line) {
						return line.map(csvCell).join(',');
					})
					.join('\r\n') + '\r\n',
			],
			{ type: 'text/csv;charset=utf-8' },
		),
	);
}
function riskColor(score) {
	return score >= 70 ? '#dc2626' : score >= 30 ? '#d97706' : '#16a34a';
}
function gauge(score) {
	var radius = 24,
		circumference = 2 * Math.PI * radius,
		svg = svgEl('svg', {
			class: 'na-gauge',
			viewBox: '0 0 62 62',
			role: 'img',
			'aria-label': _('Risk score'),
		});
	svg.appendChild(
		svgEl('circle', { cx: 31, cy: 31, r: radius, class: 'na-gauge-track' }),
	);
	svg.appendChild(
		svgEl('circle', {
			cx: 31,
			cy: 31,
			r: radius,
			class: 'na-gauge-value',
			stroke: riskColor(score),
			'stroke-dasharray': circumference,
			'stroke-dashoffset': circumference * (1 - clamp(score, 0, 100) / 100),
		}),
	);
	svg.appendChild(svgText(score, { x: 31, y: 31, class: 'na-gauge-text' }));
	return svg;
}


/* ABI v4: per-host activity. Hardware-offloaded flows bypass conntrack, so
 * byte counters are not shown; the audit reports active flows, the OAF
 * application classification and the protocols/ports each host uses. */
function hostPorts(host) {
	return (host.ports || []).slice().sort(function (a, b) {
		return a.proto.localeCompare(b.proto) || n(a.port) - n(b.port);
	});
}

function hostApps(data, ip) {
	var apps = [];
	(data.sankey_edges || []).forEach(function (item) {
		if (item.client_ip !== ip || !item.app_name) return;
		if (!apps.some(function (entry) { return entry.app_id === item.app_id; }))
			apps.push(item);
	});
	return apps.sort(function (a, b) { return n(b.hits) - n(a.hits); });
}

function hostModal(data, host) {
	var ports = hostPorts(host),
		portStats = Array.isArray(host.port_stats) ? host.port_stats : [],
		apps = hostApps(data, host.ip),
		tx = n(host.tx_bytes),
		rx = n(host.rx_bytes),
		tcpB = n(host.tcp_bytes),
		udpB = n(host.udp_bytes),
		tot = tx + rx,
		isHw = host.acct_src === 'fe_ifc',
		udpPct = (tcpB + udpB) > 0 ? Math.round((udpB * 100) / (tcpB + udpB)) : 0,
		ratio = rx > 0 ? (tx / rx).toFixed(2) + ':1' : (isHw && tx > 0 ? _('UL only') : (tx > 0 ? '∞' : '—')),
		tcp = ports.filter(function (p) { return p.proto === 'TCP'; }).length,
		udp = ports.filter(function (p) { return p.proto === 'UDP'; }).length;
	ui.showModal((dhcp(data, host.ip) ? dhcp(data, host.ip) + ' · ' : '') + host.ip + ' · ' + _('Host activity'), [
		el('div', { class: 'na-root' }, [
			el('div', { class: 'na-summary' }, [
				el('div', {}, [el('div', { class: 'na-meta' }, _('Upload / Download')), el('strong', {}, '↑ ' + bytes(tx) + ' / ↓ ' + bytes(rx))]),
				el('div', {}, [el('div', { class: 'na-meta' }, _('UL:DL / UDP%')), el('strong', {}, ratio + ' · ' + udpPct + '%')]),
				el('div', {}, [el('div', { class: 'na-meta' }, _('Active flows')), el('strong', {}, num(host.active_flows))]),
				el('div', {}, [el('div', { class: 'na-meta' }, _('TCP / UDP ports')), el('strong', {}, tcp + ' / ' + udp)]),
			]),
			el('h3', { class: 'na-title' }, _('Applications')),
			apps.length
				? el('div', { class: 'na-pill-line' }, apps.map(function (item) {
						return badge(appName(item) + ' · ' + num(item.hits), '');
					}))
				: empty(_('No classified application yet')),
			el('h3', { class: 'na-title' }, _('Ports in use')),
			portStats.length
				? el('div', { class: 'na-pill-line' }, portStats.map(function (item) {
						return badge(item.proto + ' ' + item.port + ' · ↑' + bytes(item.tx_bytes) + ' ↓' + bytes(item.rx_bytes), item.proto === 'UDP' ? 'quic' : 'ok');
					}))
				: (ports.length
					? el('div', { class: 'na-pill-line' }, ports.map(function (item) {
							return badge(item.proto + ' ' + item.port, item.proto === 'UDP' ? 'quic' : 'ok');
						}))
					: empty(_('No port recorded yet'))),
			el('p', { class: 'na-meta' }, isHw
				? _('Byte totals come from FE IFC hardware count-only MIB counters (0% CPU, covers PPE-bound and policy-routed IPv4 flows: ↑%s pkts / ↓%s pkts). On NATed IPv4 WAN return, FE IFC sees the pre-DNAT destination IP (arm the router WAN IP to observe aggregate WAN DL).').format(num(host.tx_pkts), num(host.rx_pkts))
				: (tot > 0
					? _('Byte totals come from pre-bind conntrack counters only (PPE-bound flows freeze after offload; arm /sys/kernel/debug/ppe/client_mib for exact FE IFC hardware totals).')
					: _('Waiting for flow accounting samples; arm /sys/kernel/debug/ppe/client_mib for exact FE IFC hardware totals; ports and applications come from the first packets of each flow.'))),
		]),
	]);
}

function renderTraffic(data) {
	var node = find('na-traffic');
	if (!node) return;
	clear(node);
	var hosts = (data.clients || []).filter(function (host) {
		return n(host.tx_bytes) > 0 || n(host.rx_bytes) > 0 || n(host.active_flows) > 0 || (host.ports || []).length;
	}).sort(function (a, b) {
		return (n(b.tx_bytes) + n(b.rx_bytes)) - (n(a.tx_bytes) + n(a.rx_bytes)) ||
			n(b.active_flows) - n(a.active_flows);
	});
	if (!hosts.length) {
		node.appendChild(empty(_('No active LAN host detected')));
		return;
	}
	node.appendChild(table(
		[_('LAN host'), _('↑ UL / ↓ DL'), _('UL:DL / UDP%'), _('Active flows'), _('Applications'), _('Ports in use')],
		hosts.map(function (host) {
			var ports = hostPorts(host),
				tx = n(host.tx_bytes),
				rx = n(host.rx_bytes),
				tcpB = n(host.tcp_bytes),
				udpB = n(host.udp_bytes),
				udpPct = (tcpB + udpB) > 0 ? Math.round((udpB * 100) / (tcpB + udpB)) : 0,
				isHw = host.acct_src === 'fe_ifc',
				ratio = rx > 0 ? (tx / rx).toFixed(2) + ':1' : (isHw && tx > 0 ? _('UL only') : (tx > 0 ? '∞' : '—')),
				apps = hostApps(data, host.ip);
			return el('tr', { class: 'na-traffic-row', tabindex: 0, click: function () { hostModal(data, host); }, keydown: function (ev) {
				if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); hostModal(data, host); }
			} }, [
				el('td', {}, clientIdentity(data, host.ip)),
				el('td', {}, [
					'↑ ' + bytes(tx) + ' / ↓ ' + bytes(rx) + ' ',
					badge(host.acct_src === 'fe_ifc' ? 'FE IFC' : 'CT', host.acct_src === 'fe_ifc' ? 'ok' : ''),
				]),
				cell(ratio + ' · ' + udpPct + '%'),
				cell(host.active_flows),
				cell(apps.length ? appName(apps[0]) + (apps.length > 1 ? ' +' + (apps.length - 1) : '') : '—'),
				el('td', {}, el('div', { class: 'na-pill-line' }, ports.slice(0, 6).map(function (item) {
					return badge(item.proto + ' ' + item.port, item.proto === 'UDP' ? 'quic' : 'ok');
				}).concat(ports.length > 6 ? [badge('+' + (ports.length - 6), '')] : []))),
			]);
		}),
	));
}
function renderClients(data) {
	var node = find('na-clients');
	if (!node) return;
	var clientTable = find('na-client-table');
	clear(node);
	clear(clientTable);
	var clients = (data.clients || []).slice().sort(function (a, b) {
		return (
			n(b.risk_score) - n(a.risk_score) || n(b.active_flows) - n(a.active_flows)
		);
	});
	if (!clients.length) {
		node.appendChild(
			el('div', { class: 'na-empty' }, _('No active LAN clients detected')),
		);
		return;
	}
	function selectClient(ip) {
		jumpToStream('client', ip);
	}
	var topByClient = new Map();
	(data.sankey_edges || []).forEach(function (item) {
		if (
			!item.app_name ||
			(topByClient.has(item.client_ip) &&
				n(topByClient.get(item.client_ip).hits) >= n(item.hits))
		)
			return;
		topByClient.set(item.client_ip, item);
	});
	clientTable.appendChild(
		table(
			[
				_('LAN client'),
				_('Top application'),
				_('Risk score'),
				_('Active flows'),
				_('5s new'),
				_('Unique ports'),
				_('Unique IPs'),
				_('Ports in use'),
			],
			clients.map(function (client) {
				return el('tr', {}, [
					el('td', {}, [
						el(
							'button',
							{
								class: 'na-btn',
								type: 'button',
								click: function () {
									selectClient(client.ip);
								},
							},
							clientIdentity(data, client.ip),
						),
					]),
					cell(
						topByClient.has(client.ip)
							? appName(topByClient.get(client.ip))
							: '—',
					),
					cell(client.risk_score),
					cell(client.active_flows),
					cell(client.new_flows_win),
					cell(client.uniq_dports),
					cell(client.uniq_dips),
					cell((client.ports || []).map(function (item) { return item.proto + ' ' + item.port; }).join(', ') || '—'),
				]);
			}),
		),
	);
	var grid = el('div', { class: 'na-client-grid' });
	clients.forEach(function (client) {
		var score = clamp(client.risk_score, 0, 100),
			tags = [];
		if (n(client.port_scan_hits) > 0) tags.push([_('Port scan'), '']);
		if (n(client.high_fanout_hits) > 0) tags.push([_('High fanout'), '']);
		if (n(client.flow_flood_hits) > 0)
			tags.push([_('Connection flood'), 'red']);
		if (n(client.watch_hits) > 0) tags.push([_('Rule hit'), 'red']);
		var card = el(
			'article',
			{
				class: 'na-client ' + (state.client === client.ip ? 'na-selected' : ''),
			},
			[
				el('div', { class: 'na-client-head' }, [
					el('span', { class: 'na-client-ip' }, [
						clientIdentity(data, client.ip),
					]),
					badge(
						_('Risk %s').format(score),
						score >= 70 ? 'err' : score >= 30 ? 'warn' : 'ok',
					),
				]),
				el('div', { class: 'na-client-body' }, [
					gauge(score),
					el('div', { class: 'na-client-stats' }, [
						el('span', { class: 'na-stat' }, [
							_('Active flows'),
							el('strong', {}, num(client.active_flows)),
						]),
						el('span', { class: 'na-stat' }, [
							_('5s new'),
							el('strong', {}, num(client.new_flows_win)),
						]),
						el('span', { class: 'na-stat' }, [
							_('Unique ports'),
							el('strong', {}, num(client.uniq_dports)),
						]),
						el('span', { class: 'na-stat' }, [
							_('Unique IPs'),
							el('strong', {}, num(client.uniq_dips)),
						]),
					]),
				]),
				el(
					'div',
					{ class: 'na-tags' },
					tags.map(function (tag) {
						return el('span', { class: 'na-tag ' + tag[1] }, tag[0]);
					}),
				),
				topByClient.has(client.ip)
					? badge(appName(topByClient.get(client.ip)), 'na-app')
					: null,
			],
		);
		card.setAttribute('tabindex', '0');
		card.setAttribute('role', 'button');
		card.addEventListener('click', function () {
			selectClient(client.ip);
		});
		card.addEventListener('keydown', function (event) {
			if (event.key === 'Enter' || event.key === ' ') {
				event.preventDefault();
				selectClient(client.ip);
			}
		});
		grid.appendChild(card);
	});
	node.appendChild(grid);
}
function severityLabel(value) {
	return value === 3 ? _('High') : value === 2 ? _('Medium') : _('Low');
}
function alertLabel(value) {
	return (
		{
			PORT_SCAN: _('Port scan'),
			HIGH_FANOUT: _('High fanout'),
			FLOW_FLOOD: _('Connection flood'),
		}[value] || _('Unknown')
	);
}
function renderAlerts(data) {
	var alerts = find('na-alerts'),
		hits = find('na-hits');
	if (!alerts || !hits) return;
	clear(alerts);
	clear(hits);
	alerts.appendChild(
		table(
			[
				_('Sequence'),
				_('Alert type'),
				_('Client IP'),
				_('Metric / threshold'),
				_('Sample target'),
				_('Active flows'),
			],
			(data.alerts || [])
				.filter(function (item) {
					return !state.client || item.client_ip === state.client;
				})
				.map(function (item) {
					return el('tr', {}, [
						cell(item.seq),
						cell(alertLabel(item.type)),
						cell(item.client_ip),
						cell(text(item.metric) + ' / ' + text(item.threshold)),
						cell(text(item.sample_dst_ip) + ':' + text(item.sample_dst_port)),
						cell(item.active_flows),
					]);
				}),
		),
	);
	hits.appendChild(
		table(
			[
				_('Sequence'),
				_('Severity'),
				_('Client IP'),
				_('Matched host'),
				_('Destination'),
				_('Rule'),
			],
			(data.rule_hits || [])
				.filter(function (item) {
					return !state.client || item.client_ip === state.client;
				})
				.map(function (item) {
					return el('tr', {}, [
						cell(item.seq),
						el('td', {}, [
							badge(
								severityLabel(n(item.severity)),
								n(item.severity) === 3
									? 'err'
									: n(item.severity) === 2
										? 'warn'
										: 'ok',
							),
						]),
						cell(item.client_ip),
						cell(item.host, 'na-host'),
						cell(text(item.dst_ip) + ':' + text(item.dst_port)),
						cell('#' + text(item.rule_idx)),
					]);
				}),
		),
	);
}
function ruleRow(rule) {
	return el('tr', { class: 'na-rule-row' }, [
		el('td', {}, [
			el('input', {
				type: 'checkbox',
				class: 'na-rule-enabled',
				checked: n(rule.enabled) === 1,
				change: rulesEdited,
			}),
		]),
		el('td', {}, [
			el('select', { class: 'na-rule-type', change: rulesEdited }, [
				option('suffix', _('Domain suffix'), rule.type === 'suffix'),
				option('exact', _('Exact domain'), rule.type === 'exact'),
				option('ip', _('Client IP'), rule.type === 'ip'),
				option('port', _('Destination port'), rule.type === 'port'),
			]),
		]),
		el('td', {}, [
			el('select', { class: 'na-rule-severity', change: rulesEdited }, [
				option('low', _('Low'), rule.severity === 'low'),
				option('med', _('Medium'), rule.severity === 'med'),
				option('high', _('High'), rule.severity === 'high'),
			]),
		]),
		el('td', {}, [
			el('input', {
				class: 'na-rule-value',
				value: text(rule.value),
				maxlength: 80,
				input: rulesEdited,
				change: rulesEdited,
			}),
		]),
		el('td', { class: 'na-rule-matches' }, '—'),
		el('td', {}, [
			el(
				'button',
				{
					class: 'na-btn',
					type: 'button',
					click: function () {
						this.closest('tr').remove();
						rulesEdited();
					},
				},
				_('Delete'),
			),
		]),
	]);
}
function readRule(row) {
	return {
		enabled: row.querySelector('.na-rule-enabled').checked ? 1 : 0,
		type: row.querySelector('.na-rule-type').value,
		severity: row.querySelector('.na-rule-severity').value,
		value: row.querySelector('.na-rule-value').value,
	};
}
function readRules() {
	return Array.prototype.map.call(
		find('na-rules-body').querySelectorAll('tr'),
		readRule,
	);
}
function renderRules(data) {
	var body = find('na-rules-body');
	if (!body) return;
	var signature = JSON.stringify(data.uci_rules || []);
	if (
		!state.rulesDirty &&
		signature !== state.ruleSignature &&
		!body.contains(document.activeElement)
	) {
		clear(body);
		(data.uci_rules || []).forEach(function (rule) {
			body.appendChild(ruleRow(rule));
		});
		state.ruleSignature = signature;
	}
	var enabled = (data.uci_rules || []).filter(function (rule) {
		return n(rule.enabled) === 1;
	});
	Array.prototype.forEach.call(body.querySelectorAll('tr'), function (row) {
		var configured = readRule(row);
		var liveIndex = enabled.findIndex(function (rule) {
			return (
				configured.enabled &&
				rule.type === configured.type &&
				rule.severity === configured.severity &&
				rule.value === configured.value
			);
		});
		var live = liveIndex < 0 ? null : (data.rules || [])[liveIndex];
		var type = { suffix: 1, exact: 2, ip: 3, port: 4 }[configured.type];
		var same =
			live &&
			n(live.type) === type &&
			(type < 3
				? live.domain === configured.value
				: type === 4
					? String(live.port) === configured.value
					: live.ip === configured.value.split('/')[0]);
		row.querySelector('.na-rule-matches').textContent = same
			? num(live.match_count)
			: '—';
	});
}

function saveConfig(button) {
	var invalid = state.root.querySelector('.na-controls input:invalid');
	if (invalid) {
		invalid.reportValidity();
		return Promise.resolve();
	}
	var revision = state.configRevision,
		config = readConfig();
	button.disabled = true;
	return Promise.resolve(state.pending)
		.then(function () {
			return callConfig(
				config.enabled,
				config.dpi_mode,
				config.port_scan_thresh,
				config.fanout_thresh,
				config.flow_flood_thresh,
				config.max_sample_pkts,
			);
		})
		.then(function (result) {
			if (!result || !result.ok)
				throw new Error(
					_(
						'Could not apply settings. Check the auditor service and try again.',
					),
				);
			if (revision === state.configRevision) {
				state.configDirty = false;
				setText('na-config-state', '');
			}
			notify(_('Auditor settings applied'));
			return pollSnapshot(true);
		})
		.catch(function () {
			notify(
				_('Could not apply settings. Check the auditor service and try again.'),
				'error',
			);
		})
		.finally(function () {
			button.disabled = false;
		});
}
function toggleAuditor(button) {
	var config = Object.assign({}, state.data.config, {
		enabled: state.data.running === true ? 0 : 1,
	});
	button.disabled = true;
	return Promise.resolve(state.pending)
		.then(function () {
			return callConfig(
				config.enabled,
				config.dpi_mode,
				config.port_scan_thresh,
				config.fanout_thresh,
				config.flow_flood_thresh,
				config.max_sample_pkts,
			);
		})
		.then(function (result) {
			if (!result || !result.ok) throw new Error();
			return pollSnapshot(true);
		})
		.catch(function () {
			notify(_('Could not change auditor state. Please try again.'), 'error');
		})
		.finally(function () {
			button.disabled = false;
		});
}
function saveRules(button) {
	var revision = state.rulesRevision;
	button.disabled = true;
	var rules = readRules();
	return Promise.resolve(state.pending)
		.then(function () {
			return callRules(rules);
		})
		.then(function (result) {
			if (!result || !result.ok) throw new Error();
			if (revision === state.rulesRevision) {
				state.rulesDirty = false;
				state.ruleSignature = null;
				setText('na-rules-state', '');
			}
			notify(
				result.hot_reloaded
					? _('Rules saved and hot-reloaded')
					: _('Rules saved'),
			);
			return pollSnapshot(true);
		})
		.catch(function () {
			notify(
				_('Could not save rules. Check each rule value and try again.'),
				'error',
			);
		})
		.finally(function () {
			button.disabled = false;
		});
}
var tabs = [
	['overview', _('Visual overview')],
	['rankings', _('Apps and categories')],
	['stream', _('Audit stream')],
	['clients', _('Client profiles')],
	['rules', _('Rule import and management')],
];

function renderActiveTab(data) {
	switch (state.tab) {
		case 'overview':
			renderPipeline(data);
			renderAnalytics(data);
			renderEvents(data, true);
			break;
		case 'rankings':
			renderRankings(data);
			break;
		case 'stream':
			renderEvents(data);
			break;
		case 'clients':
			renderClients(data);
			renderTraffic(data);
			renderAlerts(data);
			break;
		case 'rules':
			renderOafFiles(data);
			renderRules(data);
			break;
	}
}
function selectTab(name, focus) {
	state.tab = name;
	tabs.forEach(function (item) {
		var selected = item[0] === name,
			tab = find('na-tab-' + item[0]);
		tab.setAttribute('aria-selected', String(selected));
		tab.tabIndex = selected ? 0 : -1;
		find('na-pane-' + item[0]).hidden = !selected;
	});
	renderActiveTab(state.data);
	if (focus) find('na-tab-' + name).focus();
}
function makeTabs() {
	return el(
		'nav',
		{ class: 'na-tabs', role: 'tablist', 'aria-label': _('Audit views') },
		tabs.map(function (item, index) {
			return button(
				item[1],
				function () {
					selectTab(item[0]);
				},
				{
					id: 'na-tab-' + item[0],
					role: 'tab',
					'aria-controls': 'na-pane-' + item[0],
					keydown: function (event) {
						var next = {
							ArrowRight: index + 1,
							ArrowLeft: index - 1,
							Home: 0,
							End: tabs.length - 1,
						}[event.key];
						if (next == null) return;
						event.preventDefault();
						selectTab(tabs[(next + tabs.length) % tabs.length][0], true);
					},
				},
			);
		}),
	);
}
function pane(name, children) {
	return el(
		'section',
		{
			class: 'na-pane',
			id: 'na-pane-' + name,
			role: 'tabpanel',
			'aria-labelledby': 'na-tab-' + name,
		},
		children,
	);
}
function card(title, children) {
	return el(
		'section',
		{ class: 'na-card na-stack' },
		[el('h2', { class: 'na-title' }, title)].concat(children),
	);
}
function oafCounts(oaf) {
	return _('%s categories · %s apps · %s rules').format(
		num(oaf.cats),
		num(oaf.apps),
		num(oaf.rules),
	);
}
function renderOverviewStrip(data) {
	var values = stats(data),
		oaf = data.oaf || {},
		rings = data.rings || {};
	var latest = state.history[state.history.length - 1] || {};
	var events = data.events || [],
		clients = new Set(),
		hosts = new Set(),
		apps = new Set(),
		categories = new Set();
	events.forEach(function (item) {
		if (isClientIp(item.src_ip)) clients.add(item.src_ip);
		if (item.host) hosts.add(item.host);
		if (item.app_name) apps.add(appKey(item));
		if (item.cat_name) categories.add(categoryKey(item));
	});
	function counter(key) {
		return [].concat(values[key] || []).reduce(function (sum, value) {
			return sum + n(value);
		}, 0);
	}
	setText('na-kpi-fe-value', _('%s Mbps').format(fixed(latest.throughput)));
	setText(
		'na-kpi-fe-detail',
		_('RX %s · TX %s').format(
			bytes(counter('gdm_rx_bytes')),
			bytes(counter('gdm_tx_bytes')),
		),
	);
	find('na-kpi-fe-detail').title = _('RX %s · TX %s').format(
		_('%s packets').format(num(counter('gdm_rx_pkts'))),
		_('%s packets').format(num(counter('gdm_tx_pkts'))),
	);
	setText(
		'na-kpi-ppe-value',
		_('%s bound flows').format(num(values.foe_bound_total)),
	);
	setText(
		'na-kpi-ppe-detail',
		_('IPv4 %s · IPv6 %s').format(
			num(values.foe_v4_bound),
			num(values.foe_v6_bound),
		) +
			' · ' +
			_('0% ARM DPI'),
	);
	var coreLabels = [
		_('Core 4 · FOE + OAF/risk'),
		_('Core 5 · L7 worker'),
		_('Core 6 · reserved for tunnel offload; audit telemetry is SHM-backed'),
	],
		cores = find('na-kpi-ppe-extra'),
		header = data.hdr || {};
	clear(cores);
	[header.core4_state, header.core5_state, (data.telemetry || {}).state].forEach(
		function (status, index) {
			var label = coreLabels[index] + ' · ' + coreStatus(data, status);
			cores.appendChild(
				el('span', { class: 'na-pill', title: label, 'aria-label': label }, [
					coreDot(status),
					'C' + (index + 4),
				]),
			);
		},
	);
	setText(
		'na-kpi-l7-value',
		_('%s events').format(
			num(rings.l7_write_idx == null ? events.length : rings.l7_write_idx),
		),
	);
	setText(
		'na-kpi-l7-detail',
		_('%s clients · %s domains').format(num(clients.size), num(hosts.size)),
	);
	setText(
		'na-kpi-l7-extra',
		_('%s apps / %s categories').format(num(apps.size), num(categories.size)),
	);
	setText(
		'na-kpi-oaf-value',
		oaf.loaded ? _('%s apps').format(num(oaf.apps)) : _('Not imported'),
	);
	setText(
		'na-kpi-oaf-detail',
		oaf.loaded
			? _('%s categories · %s rules').format(num(oaf.cats), num(oaf.rules))
			: _('No external rules active'),
	);
	setText(
		'na-kpi-oaf-extra',
		[oaf.has_db ? 'oaf.db' : '', oaf.has_cfg ? 'cfg' : '']
			.filter(Boolean)
			.join(' + '),
	);
}
function overviewStrip() {
	return el(
		'section',
		{ class: 'na-strip', 'aria-label': _('Hardware and audit summary') },
		[
			['fe', _('Hardware forwarding throughput'), '#0d9488'],
			['ppe', _('PPE Hardware Flow Table'), '#5266cb'],
			['l7', _('Behavior detection'), '#b96b09'],
			['oaf', _('External OAF rule library'), '#be4167'],
		].map(function (item) {
			var prefix = 'na-kpi-' + item[0];
			return el(
				'article',
				{ class: 'na-card na-summary', style: '--na-accent:' + item[2] },
				[
					el('h3', {}, item[1]),
					el('strong', { id: prefix + '-value' }),
					el('small', { id: prefix + '-detail' }),
					item[0] === 'fe'
						? null
						: el('small', {
								id: prefix + '-extra',
								class: item[0] === 'ppe' ? 'na-pill-line' : '',
							}),
				],
			);
		}),
	);
}
function togglePolling() {
	state.paused = !state.paused;
	if (state.paused) poll.remove(pollSnapshot);
	else {
		poll.add(pollSnapshot, 2);
		pollSnapshot(true);
	}
	setText('na-pause', state.paused ? _('Resume refresh') : _('Pause refresh'));
	find('na-pause').setAttribute('aria-pressed', String(state.paused));
	renderStatus(state.data);
}
function pollSnapshot(force) {
	if (document.hidden || (state.paused && force !== true))
		return Promise.resolve();
	if (state.pending) return state.pending;
	state.pending = callSnapshot()
		.then(function (data) {
			state.data = data || {};
			updateControls(state.data.config);
			recordSample(state.data);
			renderStatus(state.data);
			renderOverviewStrip(state.data);
			renderActiveTab(state.data);
		})
		.catch(function () {
			setText(
				'na-connection',
				state.paused
					? _('Snapshot unavailable')
					: _('Snapshot unavailable. Retrying in 2 seconds…'),
			);
		})
		.finally(function () {
			state.pending = null;
		});
	return state.pending;
}

function oafResult(result) {
	if (result && result.ok) return result;
	var messages = {
		'invalid oaf.db': _('Invalid oaf.db'),
		'invalid custom_oaf.cfg': _('Invalid custom_oaf.cfg'),
		'custom_oaf.cfg is missing': _('custom_oaf.cfg is missing'),
		'OAF file is too large': _('OAF file is too large'),
		'could not hot-reload OAF rules': _('Could not hot-reload OAF rules'),
		'audit configuration busy': _('Audit configuration is busy. Try again.'),
	};
	throw new Error(
		result && Object.prototype.hasOwnProperty.call(messages, result.error)
			? messages[result.error]
			: _('OAF operation failed'),
	);
}
function hexBytes(array) {
	return Array.from(array, function (value) {
		return value.toString(16).padStart(2, '0');
	}).join('');
}
async function uploadFile(target, array) {
	var maximum = target === 'db' ? 393216 : 262144,
		chunk = 24576;
	if (array.length > maximum) throw new Error(_('OAF file is too large'));
	for (var offset = 0; offset < array.length; offset += chunk) {
		var end = Math.min(offset + chunk, array.length);
		var result = oafResult(
			await callUpload(
				target,
				offset ? 'append' : 'start',
				hexBytes(array.subarray(offset, end)),
			),
		);
		if (result.size !== end)
			throw new Error(_('OAF transfer changed. Try again.'));
		setText(
			'na-transfer-' + target,
			_('Transferred %s / %s').format(bytes(end), bytes(array.length)),
		);
	}
	if (!array.length) oafResult(await callUpload(target, 'start', ''));
	return oafResult(await callUpload(target, 'commit', ''));
}
async function readFile(target) {
	var size,
		offset = 0,
		array;
	var maximum = target === 'db' ? 393216 : 262144;
	var length = 16384;
	while (true) {
		var result = oafResult(await callRead(target, offset, length));
		if (!result.exists) throw new Error(_('OAF file does not exist'));
		if (size === undefined) {
			size = result.size;
			if (!Number.isInteger(size) || size < 0 || size > maximum)
				throw new Error(_('OAF file is too large'));
			array = new Uint8Array(size);
		}
		var hex = result.hex;
		if (
			result.size !== size ||
			result.offset !== offset ||
			typeof hex !== 'string' ||
			!/^[0-9a-f]*$/i.test(hex) ||
			hex.length !== Math.min(length, size - offset) * 2
		)
			throw new Error(_('OAF transfer changed. Try again.'));
		for (var index = 0; index < hex.length; index += 2)
			array[offset++] = parseInt(hex.slice(index, index + 2), 16);
		setText(
			'na-transfer-' + target,
			_('Transferred %s / %s').format(bytes(offset), bytes(size)),
		);
		if (offset === size) return array;
		if (result.eof) throw new Error(_('OAF transfer changed. Try again.'));
	}
}
function updateFileButtons() {
	if (!state.root) return;
	var files = state.data.oaf_files || {};
	state.root
		.querySelectorAll('.na-file-actions .na-btn')
		.forEach(function (node) {
			var required = node.dataset.file;
			node.disabled =
				state.fileBusy || (required ? !files[required + '_exists'] : false);
		});
}
async function fileAction(target, action) {
	if (state.fileBusy) return;
	state.fileBusy = true;
	updateFileButtons();
	setText('na-transfer-' + target, _('Working…'));
	try {
		var completed = await action();
		setText('na-transfer-' + target, completed === false ? '' : _('Complete'));
		if (completed === false) return;
		await state.pending;
		await pollSnapshot(true);
	} catch (error) {
		setText('na-transfer-' + target, _('OAF operation failed'));
		notify(error.message || _('OAF operation failed'), 'error');
	} finally {
		state.fileBusy = false;
		updateFileButtons();
	}
}
function setCfg(value) {
	find('na-cfg-editor').value = value;
	state.cfgDirty = false;
	setText('na-cfg-dirty', '');
}
function canReplaceCfg() {
	return (
		!state.cfgDirty || window.confirm(_('Discard unsaved custom rule edits?'))
	);
}
function decodeCfg(raw) {
	try {
		return new TextDecoder('utf-8', { fatal: true }).decode(raw);
	} catch (error) {
		throw new Error(_('Custom rules must use UTF-8'));
	}
}
function renderOafFiles(data) {
	var files = data.oaf_files || {},
		oaf = data.oaf || {};
	setText(
		'na-db-status',
		!files.db_exists
			? _('Not imported')
			: oaf.has_db && oaf.loaded
				? _('Loaded: %s · %s').format(oafCounts(oaf), bytes(files.db_size))
				: _('On disk: %s').format(bytes(files.db_size)),
	);
	setText(
		'na-db-generation',
		oaf.has_db ? _('Active generation: %s').format(num(oaf.gen)) : '',
	);
	setText(
		'na-cfg-status',
		files.cfg_exists
			? (oaf.has_cfg ? _('Loaded: %s') : _('On disk: %s')).format(
					bytes(files.cfg_size),
				)
			: _('Not imported'),
	);
	updateFileButtons();
}
function ruleFileCard(target) {
	var database = target === 'db',
		filename = database ? 'oaf.db' : 'custom_oaf.cfg';
	var input = el('input', {
		type: 'file',
		accept: database ? '.db,.bin' : '.cfg,.txt',
		'aria-label': _('Select %s file').format(filename),
	});
	function action(label, task, required) {
		return button(
			label,
			function () {
				return fileAction(target, task);
			},
			required ? { 'data-file': required } : {},
		);
	}
	var upload = action(
		_('Upload and hot-load %s').format(filename),
		async function () {
			var file = input.files[0];
			if (!file) throw new Error(_('Select a file first'));
			if (file.size > (database ? 393216 : 262144))
				throw new Error(_('OAF file is too large'));
			if (!database && !canReplaceCfg()) return false;
			var revision = state.fileRevision;
			var raw = new Uint8Array(await file.arrayBuffer());
			var content = database ? '' : decodeCfg(raw);
			await uploadFile(target, raw);
			if (!database && revision === state.fileRevision) setCfg(content);
			input.value = '';
		},
	);
	var clearFile = action(
		_('Clear %s').format(filename),
		async function () {
			if (
				!window.confirm(
					_('Remove %s and hot-reload the remaining rules?').format(filename),
				) ||
				(!database && !canReplaceCfg())
			)
				return false;
			var revision = state.fileRevision;
			oafResult(await callClear(target));
			if (!database && revision === state.fileRevision) setCfg('');
		},
		target,
	);
	var controls = [input, upload];
	if (database)
		controls.push(
			action(
				_('Compile oaf.db from custom rules'),
				async function () {
					oafResult(await callCompile());
				},
				'cfg',
			),
			action(
				_('Download oaf.db'),
				async function () {
					saveDownload(
						filename,
						new Blob([await readFile(target)], {
							type: 'application/octet-stream',
						}),
					);
				},
				'db',
			),
		);
	controls.push(clearFile);
	var contents = [
		el('strong', { id: 'na-' + target + '-status' }),
		database ? el('span', { class: 'na-meta', id: 'na-db-generation' }) : null,
		el('div', { class: 'na-toolbar-group na-file-actions' }, controls),
		el('span', {
			class: 'na-transfer',
			id: 'na-transfer-' + target,
			role: 'status',
		}),
	];
	if (!database)
		contents.push(
			el('details', {}, [
				el('summary', {}, _('UTF-8 rule editor')),
				el('textarea', {
					class: 'na-rule-editor',
					id: 'na-cfg-editor',
					spellcheck: 'false',
					'aria-label': _('UTF-8 rule editor'),
					input: function () {
						state.cfgDirty = true;
						state.fileRevision++;
						setText('na-cfg-dirty', _('Unsaved changes'));
					},
				}),
				el('div', { class: 'na-toolbar-group na-file-actions' }, [
					action(
						_('Load current rules'),
						async function () {
							if (!canReplaceCfg()) return false;
							var revision = state.fileRevision;
							var content = decodeCfg(await readFile(target));
							if (revision === state.fileRevision) setCfg(content);
						},
						'cfg',
					),
					action(_('Save and hot-reload to NPU'), async function () {
						var revision = state.fileRevision,
							content = find('na-cfg-editor').value;
						await uploadFile(target, new TextEncoder().encode(content));
						if (revision === state.fileRevision) setCfg(content);
					}),
					el('span', { class: 'na-dirty', id: 'na-cfg-dirty' }),
				]),
			]),
		);
	return card(
		database
			? _('External compiled rules (oaf.db)')
			: _('Custom text rules (custom_oaf.cfg)'),
		contents,
	);
}

function overviewCard(title, action, children, cls) {
	return el(
		'section',
		{ class: 'na-card na-overview-card ' + (cls || '') },
		[
			el('div', { class: 'na-chart-head' }, [
				el('h2', { class: 'na-title' }, title),
				action,
			]),
		].concat(children),
	);
}

function compositionToggle() {
	return el(
		'div',
		{
			class: 'na-segmented',
			role: 'group',
			'aria-label': _('Traffic composition'),
		},
		[
			['category', _('Application categories')],
			['protocol', _('L7 protocols')],
		].map(function (item) {
			return button(
				item[1],
				function () {
					state.composition = item[0];
					renderComposition(state.data);
				},
				{ id: 'na-composition-' + item[0], class: 'na-legend-item' },
			);
		}),
	);
}

function dashboard(data) {
	var cfg = data.config || {};
	return el('div', { class: 'cbi-map na-root' }, [
		el('style', {}, css),
		el('div', { class: 'na-header' }, [
			el('div', { class: 'na-header-main' }, [
				el('h2', { class: 'na-title' }, _('NPU Traffic Behavior Audit')),
				el('span', { id: 'na-status' }, statusBadge(statusCode(data))),
			]),
			el('div', { class: 'na-toolbar-group' }, [
				el('span', { id: 'na-connection', class: 'na-connection' }, _('2s')),
				button(_('Pause refresh'), togglePolling, {
					id: 'na-pause',
					'aria-pressed': 'false',
				}),
				button(_('Refresh now'), function () {
					return pollSnapshot(true);
				}),
				button(_('Export CSV'), exportCsv),
			]),
		]),
		overviewStrip(),
		makeTabs(),
		pane('overview', [
			el('details', { class: 'na-card na-control-strip' }, [
				el('summary', { class: 'na-title' }, _('Auditor controls')),
				el('div', { class: 'na-toolbar na-block' }, [
					el(
						'button',
						{
							id: 'na-toggle',
							class: 'na-btn na-btn-primary',
							type: 'button',
							click: function () {
								return toggleAuditor(this);
							},
						},
						data.running === true ? _('Stop Auditor') : _('Start Auditor'),
					),
				]),
				el('div', { class: 'na-controls' }, [
					el('label', { class: 'na-field' }, [
						_('Enable Auditor'),
						el('input', {
							id: 'na-enabled',
							type: 'checkbox',
							checked: n(cfg.enabled) === 1,
							change: configEdited,
						}),
					]),
					el('label', { class: 'na-field' }, [
						_('DPI Mode'),
						el('select', { id: 'na-dpi', change: configEdited }, [
							option(
								'1',
								_('L7 ports: 53/80/443/8080/8443'),
								n(cfg.dpi_mode) === 1,
							),
							option('2', _('All bound flows'), n(cfg.dpi_mode) === 2),
							option('0', _('Off'), n(cfg.dpi_mode) === 0),
						]),
					]),
					controlInput(
						'na-port',
						_('Port scan threshold'),
						cfg.port_scan_thresh,
						[5, 255],
					),
					controlInput(
						'na-fanout',
						_('Fanout threshold'),
						cfg.fanout_thresh,
						[5, 255],
					),
					controlInput(
						'na-flood',
						_('Flow flood threshold'),
						cfg.flow_flood_thresh,
						[16, 4096],
					),
					controlInput(
						'na-samples',
						_('Maximum sample packets'),
						cfg.max_sample_pkts,
						[1, 64],
					),
					el(
						'button',
						{
							class: 'na-btn na-btn-primary',
							type: 'button',
							click: function () {
								return saveConfig(this);
							},
						},
						_('Save and apply'),
					),
				]),
				el('span', { id: 'na-config-state', class: 'na-dirty' }),
			]),
			overviewCard(
				_('Real-time hardware pipeline'),
				el(
					'span',
					{ class: 'na-muted' },
					_('AN7581 pure-NPU dual-core telemetry; Core 6 is reserved for tunnel offload'),
				),
				[el('div', { id: 'na-pipeline' })],
				'na-pipeline-card',
			),
			el('div', { class: 'na-analytics' }, [
				overviewCard(
					_('Real-time throughput and bypass sampling trend'),
					el('div', { id: 'na-throughput-kpis', class: 'na-kpis' }),
					[
						el('div', {
							id: 'na-throughput-chart',
							class: 'na-plot na-throughput',
						}),
						el('div', {
							id: 'na-throughput-legend',
							class: 'na-legend na-throughput-legend',
						}),
					],
				),
				overviewCard(
					_('Traffic composition'),
					compositionToggle(),
					[
						el('div', { class: 'na-donut-wrap' }, [
							el('div', { id: 'na-donut', class: 'na-donut' }),
							el('div', { id: 'na-donut-legend', class: 'na-donut-legend' }),
						]),
						el('div', { id: 'na-category-prompt' }, [
							button(
								_('No OAF rules imported · Open rule center'),
								function () {
									selectTab('rules', true);
								},
								{ class: 'na-legend-item na-selected' },
							),
						]),
						el('div', {
							id: 'na-protocol-footer',
							class: 'na-legend na-composition-footer',
						}),
					],
					'na-composition',
				),
			]),
			el('div', { class: 'na-analytics na-analytics-activity' }, [
				overviewCard(
					_('Client → application behavior'),
					el(
						'span',
						{ class: 'na-muted' },
						_('Click a device or app to filter logs'),
					),
					[
						el('div', { id: 'na-device-matrix', class: 'na-device-matrix' }),
						el('div', { class: 'na-matrix-footer' }, [
							button(
								_('Client profiles') + ' →',
								function () {
									selectTab('clients', true);
								},
								{ class: 'na-link' },
							),
						]),
					],
				),
				overviewCard(_('Event timeline and top domains'), null, [
					el('div', { id: 'na-timeline', class: 'na-plot na-timeline' }),
					el(
						'div',
						{ class: 'na-timeline-legend' },
						engines.map(function (item) {
							return el('span', { class: 'na-meta' }, [
								swatch(item[1]),
								protocolLabel(item[0]),
							]);
						}),
					),
					el('div', { class: 'na-domain-heading' }, [
						el('h3', { class: 'na-title' }, _('Top 6 domains')),
					]),
					el('div', { id: 'na-domains', class: 'na-domain-list' }),
				]),
			]),
			overviewCard(
				_('Latest activity'),
				button(
					_('View all logs') + ' →',
					function () {
						jumpToStream('protocol', 'ALL');
					},
					{ class: 'na-link' },
				),
				[el('div', { id: 'na-preview', class: 'na-preview' })],
			),
		]),
		pane('rankings', [
			card(_('Category breakdown'), [el('div', { id: 'na-category-table' })]),
			card(_('Top identified apps'), [el('div', { id: 'na-app-table' })]),
		]),
		pane('stream', [
			el('section', { class: 'na-card' }, [
				el('div', { class: 'na-toolbar' }, [
					el('div', {}, [
						el('h2', { class: 'na-title' }, _('Live L7 domain event stream')),
						el(
							'p',
							{ class: 'na-subtitle' },
							_('Search, filter, and inspect decoded traffic'),
						),
					]),
					el('div', { class: 'na-toolbar-group' }, [
						el('input', {
							id: 'na-search',
							placeholder: _('Search client, domain or app'),
							'aria-label': _('Search client, domain or app'),
							input: function () {
								state.filter = this.value;
								renderEvents(state.data);
							},
						}),
						el(
							'select',
							{
								id: 'na-protocol',
								'aria-label': _('Detection engine'),
								change: function () {
									state.protocol = this.value;
									renderEvents(state.data);
								},
							},
							[
								option('ALL', _('All protocols'), true),
								option('QUIC', _('QUIC')),
							].concat(
								engines.concat(otherEngines).map(function (item) {
									return option(item[0], protocolLabel(item[0]));
								}),
							),
						),
						el('select', {
							id: 'na-category',
							'aria-label': _('Category'),
							change: function () {
								state.category = this.value;
								renderEvents(state.data);
							},
						}),
						el('select', {
							id: 'na-client-filter',
							'aria-label': _('LAN client'),
							change: function () {
								state.client = this.value;
								renderEvents(state.data);
							},
						}),
						button(_('Export CSV'), exportCsv),
					]),
				]),
				el('div', { id: 'na-filters', class: 'na-filter-bar' }),
				el('div', { id: 'na-events' }),
			]),
		]),
		pane('clients', [
			card(_('Active client risk profiles'), [
				el('div', { id: 'na-clients' }),
				el('h3', { class: 'na-title' }, _('Client details')),
				el('div', { id: 'na-client-table' }),
			]),
			card(_('LAN host activity'), [
				el('p', { class: 'na-meta' }, _('Active flows, classified applications and ports per LAN host. Click a host for details.')),
				el('div', { id: 'na-traffic' }),
			]),
			el('section', { class: 'na-card' }, [
				el('h2', { class: 'na-title' }, _('Security alerts and rule hits')),
				el('div', { class: 'na-grid' }, [
					el('div', {}, [
						el('h3', { class: 'na-alert-title' }, _('OAF/risk rule hits (computed on Core 4)')),
						el('div', { id: 'na-hits' }),
					]),
					el('div', {}, [
						el('h3', { class: 'na-alert-title' }, _('Core 4 anomaly alerts')),
						el('div', { id: 'na-alerts' }),
					]),
				]),
			]),
		]),
		pane('rules', [
			el(
				'div',
				{ class: 'na-notice' },
				_(
					'Firmware ships with no built-in rules. Import an external database or custom rules as needed.',
				),
			),
			el('div', { class: 'na-grid' }, [
				ruleFileCard('db'),
				ruleFileCard('cfg'),
			]),
			el('section', { class: 'na-card' }, [
				el('div', { class: 'na-toolbar' }, [
					el('div', {}, [
						el('h2', { class: 'na-title' }, _('Core 4 + Core 5 dual-core high-risk watchlist')),
						el(
							'p',
							{ class: 'na-subtitle' },
							_('SHM-compatible Core 6 match counters update from the Core 4 OAF/risk engine; Core 6 remains reserved for tunnel offload'),
						),
					]),
					el('div', { class: 'na-toolbar-group' }, [
						el('span', { id: 'na-rules-state', class: 'na-dirty' }),
						el(
							'button',
							{
								class: 'na-btn',
								type: 'button',
								click: function () {
									if (readRules().length >= 64) {
										notify(_('Maximum 64 rules'), 'warning');
										return;
									}
									find('na-rules-body').appendChild(
										ruleRow({
											enabled: 1,
											type: 'suffix',
											severity: 'med',
											value: '',
										}),
									);
									rulesEdited();
								},
							},
							_('Add rule'),
						),
						el(
							'button',
							{
								class: 'na-btn na-btn-primary',
								type: 'button',
								click: function () {
									return saveRules(this);
								},
							},
							_('Save and hot-reload rules'),
						),
					]),
				]),
				el('div', { class: 'na-table' }, [
					el('table', {}, [
						el('thead', {}, [
							el(
								'tr',
								{},
								[
									_('Enabled'),
									_('Type'),
									_('Severity'),
									_('Value'),
									_('Matches'),
									_('Action'),
								].map(function (header) {
									return el('th', {}, header);
								}),
							),
						]),
						el('tbody', { id: 'na-rules-body' }),
					]),
				]),
			]),
		]),
	]);
}

return view.extend({
	load: function () {
		return L.resolveDefault(callSnapshot(), {
			available: false,
			running: false,
			config: {},
			uci_rules: [],
		});
	},
	render: function (data) {
		state.data = data || {};
		state.root = dashboard(state.data);
		if (state.data.available !== true) {
			clear(state.root);
			state.root.appendChild(el('style', {}, css));
			state.root.appendChild(
				el('div', { class: 'na-card na-notice' }, [
					el('h2', { class: 'na-title' }, _('NPU Traffic Behavior Audit')),
					el(
						'p',
						{},
						_(
							'This view requires the AN7581 AMP idle-core kernel and the airoha-npu-audit package.',
						),
					),
				]),
			);
			return state.root;
		}
		recordSample(state.data);
		renderStatus(state.data);
		renderOverviewStrip(state.data);
		selectTab(state.tab);
		observePlots();
		poll.remove(pollSnapshot);
		poll.add(pollSnapshot, 2);
		return state.root;
	},
	handleSave: null,
	handleSaveApply: null,
	handleReset: null,
});
