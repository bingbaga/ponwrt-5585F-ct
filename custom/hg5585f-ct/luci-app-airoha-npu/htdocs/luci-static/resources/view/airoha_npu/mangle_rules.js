'use strict';
'require view';
'require form';
'require uci';
'require ui';
'require network';
'require rpc';
'require poll';

var callStatus = rpc.declare({ object: 'luci.npu_policy', method: 'getStatus' });
var callReload = rpc.declare({ object: 'luci.npu_policy', method: 'reload' });
var callFlush = rpc.declare({ object: 'luci.npu_policy', method: 'flush' });
var callLookupRoute = rpc.declare({ object: 'luci.airoha_npu', method: 'lookupPolicyRoute', params: ['ip'] });

var IGNORED_DEVICES = {
	lo: true,
	tunl0: true,
	gre0: true,
	gretap0: true,
	erspan0: true,
	dummy0: true,
	sit0: true,
	ip6tnl0: true,
	omci0: true,
	oam0: true
};

var LIVE_CSS = '\
.npup-root{\
  --npup-bg:var(--surface-color,var(--background-color-high,#fff));\
  --npup-bg-sub:var(--surface-inset,var(--surface-muted,var(--background-color-medium,#f8fafc)));\
  --npup-bg-track:var(--surface-contrast,var(--surface-active,var(--background-color-medium,#e2e8f0)));\
  --npup-bd:var(--border-color,var(--border-color-medium,#cbd5e1));\
  --npup-bd-low:var(--border-muted,var(--border-subtle,var(--border-color-low,#e2e8f0)));\
  --npup-fg:var(--text-strong,var(--text-color-highest,#0f172a));\
  --npup-fg-2:var(--text-color,var(--text-color-high,#1e293b));\
  --npup-muted:var(--muted-text,var(--text-color-medium,#64748b));\
  --npup-pri:var(--primary,var(--primary-color-high,#2563eb));\
  --npup-ok:#16a34a;\
  --npup-warn:#d97706;\
  --npup-err:#dc2626;\
  display:flex;flex-direction:column;gap:12px;margin-bottom:16px;color:var(--npup-fg-2)\
}\
@media (prefers-color-scheme: dark){\
  :root:not([data-argon-mode="light"]):not([data-darkmode="false"]) .npup-root{\
    --npup-bg:var(--surface-color,var(--background-color-high,#252526));\
    --npup-bg-sub:var(--surface-inset,var(--surface-muted,var(--background-color-medium,#1e1e1e)));\
    --npup-bg-track:var(--surface-contrast,var(--surface-active,var(--background-color-medium,#3c3c3c)));\
    --npup-bd:var(--border-color,var(--border-color-medium,#3c3c3c));\
    --npup-bd-low:var(--border-muted,var(--border-subtle,var(--border-color-low,#333)));\
    --npup-fg:var(--text-strong,var(--text-color-highest,#e6e6e6));\
    --npup-fg-2:var(--text-color,var(--text-color-high,#ccc));\
    --npup-muted:var(--muted-text,var(--text-color-medium,#adb5bd));\
    --npup-ok:#22c55e;\
    --npup-warn:#f59e0b;\
    --npup-err:#f87171\
  }\
}\
:root[data-argon-mode="dark"] .npup-root,[data-darkmode="true"] .npup-root{\
  --npup-bg:var(--surface-color,var(--background-color-high,#252526));\
  --npup-bg-sub:var(--surface-inset,var(--surface-muted,var(--background-color-medium,#1e1e1e)));\
  --npup-bg-track:var(--surface-contrast,var(--surface-active,var(--background-color-medium,#3c3c3c)));\
  --npup-bd:var(--border-color,var(--border-color-medium,#3c3c3c));\
  --npup-bd-low:var(--border-muted,var(--border-subtle,var(--border-color-low,#333)));\
  --npup-fg:var(--text-strong,var(--text-color-highest,#e6e6e6));\
  --npup-fg-2:var(--text-color,var(--text-color-high,#ccc));\
  --npup-muted:var(--muted-text,var(--text-color-medium,#adb5bd));\
  --npup-ok:#22c55e;\
  --npup-warn:#f59e0b;\
  --npup-err:#f87171\
}\
.npup-root *{box-sizing:border-box}\
.npup-hdr{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:10px;padding:11px 14px;border-radius:10px;border:1px solid var(--npup-bd);background:var(--npup-bg)}\
.npup-hdr-l{display:flex;flex-wrap:wrap;align-items:center;gap:8px;min-width:0}\
.npup-hdr-r{display:flex;flex-wrap:wrap;align-items:center;gap:8px}\
.npup-title{font-size:14px;font-weight:700;color:var(--npup-fg)}\
.npup-badge{display:inline-flex;align-items:center;gap:5px;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:600;line-height:1.35;white-space:nowrap}\
.npup-badge-ok{background:#16a34a;color:#fff}\
.npup-badge-warn{background:#d97706;color:#fff}\
.npup-badge-err{background:#dc2626;color:#fff}\
.npup-badge-pri{background:var(--npup-pri);color:#fff}\
.npup-badge-off{background:var(--npup-bg-sub);border:1px solid var(--npup-bd);color:var(--npup-muted)}\
.npup-dot{width:8px;height:8px;border-radius:50%;display:inline-block;flex-shrink:0}\
.npup-dot-live{background:var(--npup-ok);animation:npupPulse 1.8s ease-in-out infinite}\
.npup-dot-off{background:var(--npup-muted)}\
.npup-dot-err{background:var(--npup-err)}\
@keyframes npupPulse{0%,100%{opacity:1;transform:scale(1)}50%{opacity:.4;transform:scale(.82)}}\
.npup-paused .npup-dot-live{animation-play-state:paused;opacity:.55}\
.npup-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px}\
@media (max-width:900px){.npup-grid{grid-template-columns:repeat(2,minmax(0,1fr))}}\
@media (max-width:520px){.npup-grid{grid-template-columns:1fr}}\
.npup-card{background:var(--npup-bg);border:1px solid var(--npup-bd);border-radius:10px;padding:12px 14px;display:flex;flex-direction:column;justify-content:space-between;gap:7px;min-width:0}\
.npup-card-lbl{font-size:12px;color:var(--npup-muted);display:flex;align-items:center;justify-content:space-between;gap:6px}\
.npup-kpi{font-size:22px;font-weight:700;line-height:1.15;color:var(--npup-fg);font-variant-numeric:tabular-nums}\
.npup-unit{font-size:12px;font-weight:500;color:var(--npup-muted);margin-left:4px}\
.npup-sub{font-size:11.5px;color:var(--npup-muted);line-height:1.35}\
.npup-bar{width:100%;height:6px;border-radius:999px;background:var(--npup-bg-track);overflow:hidden}\
.npup-bar-fill{height:100%;border-radius:999px;transition:width .35s ease}\
.npup-chart-card{background:var(--npup-bg);border:1px solid var(--npup-bd);border-radius:10px;padding:10px 14px}\
.npup-chart-hdr{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px;margin-bottom:6px;font-size:12px}\
.npup-legend{display:flex;align-items:center;gap:12px;font-size:11.5px;color:var(--npup-muted)}\
.npup-legend-item{display:inline-flex;align-items:center;gap:5px}\
.npup-sw{width:10px;height:3px;border-radius:2px;display:inline-block}\
.npup-mono{font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;font-variant-numeric:tabular-nums}\
';

function populateListValue(opt, entries) {
	entries.forEach(function(item) {
		opt.value(item[0], item[1]);
	});
}

function sectionChoiceEntries(type, includeAny, configuredIds, labelFn) {
	var entries = [];
	var seen = {};
	if (includeAny) {
		entries.push([ '', _('任意') ]);
		seen[''] = true;
	}
	uci.sections('npu_policy', type).forEach(function(sec) {
		var id = sec['.name'];
		var label = labelFn ? labelFn(sec) : (sec.name || id);
		entries.push([ id, label ]);
		seen[id] = true;
	});
	(configuredIds || []).forEach(function(id) {
		if (id && !seen[id]) {
			entries.push([ id, _('%s（已删除，请重选）').format(id) ]);
			seen[id] = true;
		}
	});
	return entries;
}

function ingressDeviceEntries(devices, configuredDevices) {
	var seen = {};
	var upList = [];
	var downList = [];
	var entries = [];

	(devices || []).forEach(function(device) {
		var name = device && device.getName();
		if (!name || seen[name])
			return;
		if (IGNORED_DEVICES[name] && configuredDevices.indexOf(name) < 0)
			return;
		seen[name] = true;
		var label = '%s（%s）'.format(name, device.isUp() ? _('已启用') : _('未启用'));
		if (name == 'br-lan')
			entries.unshift([ name, label ]);
		else if (device.isUp())
			upList.push([ name, label ]);
		else
			downList.push([ name, label ]);
	});

	entries = entries.concat(upList, downList);
	(configuredDevices || []).forEach(function(name) {
		if (name && !seen[name]) {
			entries.push([ name, '%s（%s）'.format(name, _('已配置，当前未检测到')) ]);
			seen[name] = true;
		}
	});
	if (!entries.length)
		entries.push([ 'br-lan', 'br-lan' ]);
	return entries;
}

function sectionDisplayName(type, id) {
	if (!id)
		return _('任意');
	return uci.get('npu_policy', id, 'name') || id;
}

function ruleMatchSummary(sid) {
	var ingress = uci.get('npu_policy', sid, 'ingress') || 'br-lan';
	var src = uci.get('npu_policy', sid, 'src_list') || '';
	var srcInv = uci.get('npu_policy', sid, 'src_invert') == '1';
	var dst = uci.get('npu_policy', sid, 'dst_list') || '';
	var dstInv = uci.get('npu_policy', sid, 'dst_invert') == '1';
	var proto = uci.get('npu_policy', sid, 'protocol') || 'any';
	var dmin = uci.get('npu_policy', sid, 'dport_min') || '0';
	var dmax = uci.get('npu_policy', sid, 'dport_max') || '65535';
	var srcText = src ? ((srcInv ? '!' : '') + sectionDisplayName('address_list', src)) : _('任意');
	var dstText = dst ? ((dstInv ? '!' : '') + sectionDisplayName('address_list', dst)) : _('任意');
	var protoText = proto == 'any' ? _('任意协议') : proto.toUpperCase();
	if (proto != 'any' && (dmin != '0' || dmax != '65535'))
		protoText += ':' + dmin + '-' + dmax;
	return '%s · %s → %s · %s'.format(ingress, srcText, dstText, protoText);
}

function ruleActionSummary(sid) {
	var action = uci.get('npu_policy', sid, 'action') || 'direct';
	if (action == 'direct')
		return _('直连（双向 PPe）');
	var routeId = uci.get('npu_policy', sid, 'route') || '';
	if (!routeId)
		return _('策略路由（未选择）');
	var rname = sectionDisplayName('policy_route', routeId);
	var rmark = uci.get('npu_policy', routeId, 'mark') || '';
	return rmark ? _('策略路由 → %s (%s)').format(rname, rmark) : _('策略路由 → %s').format(rname);
}

function formatClock(dateObj) {
	function pad(n) { return n < 10 ? '0' + n : String(n); }
	return pad(dateObj.getHours()) + ':' + pad(dateObj.getMinutes()) + ':' + pad(dateObj.getSeconds());
}

function formatRate(val) {
	if (!val || val <= 0)
		return '0';
	if (val >= 10)
		return String(Math.round(val));
	return val.toFixed(1);
}

function buildSparklineSvg(boundSeries, rateSeries) {
	var w = 640;
	var h = 74;
	var padX = 6;
	var padY = 8;
	var count = Math.max(boundSeries.length, 2);
	var maxBound = 4;
	var maxRate = 4;
	var i;

	for (i = 0; i < boundSeries.length; i++)
		if (boundSeries[i] > maxBound) maxBound = boundSeries[i];
	for (i = 0; i < rateSeries.length; i++)
		if (rateSeries[i] > maxRate) maxRate = rateSeries[i];

	function makePoints(arr, maxV) {
		var pts = [];
		var n = arr.length;
		var step = (w - padX * 2) / Math.max(count - 1, 1);
		var offset = (count - n) * step;
		for (var j = 0; j < n; j++) {
			var x = padX + offset + j * step;
			var y = (h - padY) - ((arr[j] / maxV) * (h - padY * 2));
			pts.push(x.toFixed(1) + ',' + y.toFixed(1));
		}
		return pts;
	}

	var bPts = makePoints(boundSeries, maxBound);
	var rPts = makePoints(rateSeries, maxRate);
	var areaPath = '';
	if (bPts.length >= 2) {
		var firstX = bPts[0].split(',')[0];
		var lastX = bPts[bPts.length - 1].split(',')[0];
		areaPath = 'M ' + firstX + ',' + (h - padY) + ' L ' + bPts.join(' L ') + ' L ' + lastX + ',' + (h - padY) + ' Z';
	}

	var svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
	svg.setAttribute('viewBox', '0 0 ' + w + ' ' + h);
	svg.setAttribute('preserveAspectRatio', 'none');
	svg.setAttribute('style', 'width:100%;height:74px;display:block;');

	var gridY = [ padY, Math.round(h / 2), h - padY ];
	gridY.forEach(function(gy) {
		var line = document.createElementNS('http://www.w3.org/2000/svg', 'line');
		line.setAttribute('x1', String(padX));
		line.setAttribute('x2', String(w - padX));
		line.setAttribute('y1', String(gy));
		line.setAttribute('y2', String(gy));
		line.setAttribute('stroke', 'var(--npup-bd-low)');
		line.setAttribute('stroke-width', '1');
		svg.appendChild(line);
	});

	if (areaPath) {
		var area = document.createElementNS('http://www.w3.org/2000/svg', 'path');
		area.setAttribute('d', areaPath);
		area.setAttribute('fill', 'rgba(22,163,74,0.14)');
		svg.appendChild(area);
	}
	if (bPts.length >= 2) {
		var bLine = document.createElementNS('http://www.w3.org/2000/svg', 'polyline');
		bLine.setAttribute('points', bPts.join(' '));
		bLine.setAttribute('fill', 'none');
		bLine.setAttribute('stroke', 'var(--npup-ok)');
		bLine.setAttribute('stroke-width', '2');
		svg.appendChild(bLine);
	}
	if (rPts.length >= 2) {
		var rLine = document.createElementNS('http://www.w3.org/2000/svg', 'polyline');
		rLine.setAttribute('points', rPts.join(' '));
		rLine.setAttribute('fill', 'none');
		rLine.setAttribute('stroke', 'var(--npup-pri)');
		rLine.setAttribute('stroke-width', '1.8');
		rLine.setAttribute('stroke-dasharray', '4 3');
		svg.appendChild(rLine);
	}

	return svg;
}

return view.extend({
	load: function() {
		return Promise.all([
			uci.load('npu_policy'),
			L.resolveDefault(callStatus(), {}),
			L.resolveDefault(network.getDevices(), [])
		]);
	},

	render: function(data) {
		var initialStatus = data[1] || {};
		var devices = data[2] || [];
		var rules = uci.sections('npu_policy', 'rule');
		var configuredIngress = [];
		var configuredSrc = [];
		var configuredDst = [];
		var configuredRoutes = [];

		rules.forEach(function(sec) {
			if (sec.ingress && configuredIngress.indexOf(sec.ingress) < 0)
				configuredIngress.push(sec.ingress);
			if (sec.src_list && configuredSrc.indexOf(sec.src_list) < 0)
				configuredSrc.push(sec.src_list);
			if (sec.dst_list && configuredDst.indexOf(sec.dst_list) < 0)
				configuredDst.push(sec.dst_list);
			if (sec.route && configuredRoutes.indexOf(sec.route) < 0)
				configuredRoutes.push(sec.route);
		});

		/* --- Live Realtime Dashboard (inspired by /cgi-bin/luci/admin/status/npu) --- */
		var liveState = {
			paused: false,
			prev: null,
			prevTs: 0,
			boundHistory: [],
			rateHistory: [],
			maxPoints: 30
		};

		var liveRoot = E('div', { 'class': 'npup-root' });
		var dotEl = E('span', { 'class': 'npup-dot npup-dot-live' });
		var mainBadgeEl = E('span', { 'class': 'npup-badge npup-badge-off' }, _('检测中…'));
		var ifcBadgeEl = E('span', { 'class': 'npup-badge npup-badge-off' }, 'FE IFC');
		var metaBadgesEl = E('span', { style: 'display:inline-flex;flex-wrap:wrap;gap:6px;align-items:center;' });
		var clockEl = E('span', { 'class': 'npup-mono npup-sub' }, '--:--:--');

		var pauseBtn = E('button', {
			type: 'button',
			'class': 'btn cbi-button',
			style: 'height:28px;padding:0 10px;font-size:12px;',
			click: function() {
				liveState.paused = !liveState.paused;
				liveRoot.classList.toggle('npup-paused', liveState.paused);
				pauseBtn.textContent = liveState.paused ? _('恢复实时') : _('暂停刷新');
			}
		}, _('暂停刷新'));

		var flushBtn = E('button', {
			type: 'button',
			'class': 'btn cbi-button cbi-button-reset',
			style: 'height:28px;padding:0 10px;font-size:12px;',
			click: function() {
				return L.resolveDefault(callFlush(), { ok: false }).then(function(res) {
					if (res && res.ok) {
						ui.addNotification(null, E('p', _('已清空 PPE 策略流表，新流将自动重新学习。')), 'info');
						return L.resolveDefault(callStatus(), {}).then(updateLivePanel);
					}
					ui.addNotification(null, E('p', _('清空失败：%s').format((res && res.message) || _('未知错误'))), 'warning');
				});
			}
		}, _('清空 PPE 策略表'));

		var kpiBoundVal = E('div', { 'class': 'npup-kpi' }, '0');
		/* ── Route lookup: an IP is checked against the PPE cache first, then
		   against the live rule set when nothing is cached. ── */
		var lookupInput = E('input', {
			'type': 'text', 'placeholder': _('例如 1.1.1.1'),
			'class': 'cbi-input-text npup-mono', 'style': 'flex:1;min-width:160px;height:28px;font-size:12px;'
		});
		var lookupResult = E('div', { 'style': 'margin-top:10px;font-size:12px;line-height:1.6;' });
		var lookupGo = E('button', {
			'type': 'button', 'class': 'btn cbi-button cbi-button-apply',
			'style': 'height:28px;padding:0 12px;font-size:12px;',
			'click': function() {
				var ip = (lookupInput.value || '').trim();
				if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) {
					lookupResult.textContent = _('请输入一个合法的 IPv4 地址');
					return;
				}
				lookupResult.textContent = _('查询中…');
				return L.resolveDefault(callLookupRoute(ip), { error: _('RPC 调用失败') }).then(function(res) {
					lookupResult.replaceChildren(renderLookupResult(res || {}));
				}).catch(function(e) {
					lookupResult.textContent = _('查询失败：%s').format(e.message);
				});
			}
		}, _('查询'));
		lookupInput.addEventListener('keydown', function(ev) {
			if (ev.key === 'Enter') lookupGo.click();
		});
		var lookupBtn = E('button', {
			'type': 'button', 'class': 'btn cbi-button',
			'style': 'height:28px;padding:0 10px;font-size:12px;',
			'click': function() {
				lookupInput.value = '';
				lookupResult.textContent = '';
				ui.showModal(_('查询策略路由路径'), [
					E('p', { 'class': 'npup-sub', 'style': 'margin:0 0 8px 0;font-size:12px;' },
						_('输入目的 IP：已在 PPE 缓存中的流直接显示实际转发路径并标记 cached，未缓存的按当前规则返回将命中的路径。')),
					E('div', { 'style': 'display:flex;gap:8px;align-items:center;' }, [ lookupInput, lookupGo ]),
					lookupResult,
					E('div', { 'class': 'right', 'style': 'margin-top:14px' }, E('button', {
						'type': 'button', 'class': 'btn cbi-button-neutral',
						'click': function() { ui.hideModal(); }
					}, _('关闭')))
				]);
				lookupInput.focus();
			}
		}, _('查询路由'));

		function renderLookupResult(res) {
			if (res.error)
				return E('p', { 'class': 'npup-sub' }, _('查询失败：%s').format(res.error));
			var cached = !!res.cached;
			var viaPolicy = res.via === 'policy';
			var body = E('div', {});
			body.appendChild(E('div', { 'style': 'display:flex;align-items:center;gap:8px;margin-bottom:8px;' }, [
				E('span', { 'class': 'npup-mono', 'style': 'font-size:13px;font-weight:600;' }, res.ip),
				cached
					? E('span', { 'class': 'npup-badge npup-badge-ok' }, 'cached')
					: E('span', { 'class': 'npup-badge npup-badge-off' }, _('未缓存，按当前规则预测'))
			]));
			var steps = [
				E('li', {}, _('客户端 → 本机（%s）').format(cached ? _('PPE 硬件表项转发') : _('首包进入 Linux')))
			];
			if (viaPolicy) {
				steps.push(E('li', {}, _('本机 → 旁路由 %s（策略路由 table 100，mark %s）').format(res.gateway || '-', res.mark || '-')));
				steps.push(E('li', {}, _('旁路由 → %s（非 CN 目标）').format(res.ip)));
			} else {
				var nh = cached ? (res.direct_nh || '-') : ((res.route || '').match(/via ([\d.]+)/) || [])[1];
				steps.push(E('li', {}, nh ? _('本机 → %s（默认路由直连）').format(nh) : _('本机 → 目标（直连）')));
			}
			body.appendChild(E('ol', { 'style': 'margin:0 0 8px 18px;padding:0;' }, steps));
			if (cached) {
				var rows = (res.entries || []).map(function(e) {
					return E('tr', {}, [
						E('td', { 'class': 'npup-mono' }, e.index),
						E('td', {}, e.direction === 'return' ? _('回程') : _('正向')),
						E('td', { 'class': 'npup-mono' }, e.src_mac + ' → ' + e.dst_mac),
						E('td', { 'class': 'npup-mono' }, e.tuple)
					]);
				});
				rows.unshift(E('tr', {}, [ E('th', {}, _('表项')), E('th', {}, _('方向')), E('th', {}, _('MAC')), E('th', {}, _('五元组')) ]));
				body.appendChild(E('table', { 'class': 'npup-table', 'style': 'width:100%;font-size:11.5px;' }, rows));
			} else {
				var ruleText = { cn: _('命中 list_cnip：CN 目标，直连'), reserved: _('命中 npu_reserved_v4：保留地址，直连'), direct: _('命中直连规则（bypass）：直连'), policy: _('未命中 CN 列表：打 mark %s，走策略路由').format(res.mark || '-') }[res.rule] || res.rule;
				body.appendChild(E('p', { 'class': 'npup-sub', 'style': 'margin:0 0 4px 0;' }, ruleText));
				if (res.route)
					body.appendChild(E('p', { 'class': 'npup-mono', 'style': 'margin:0;font-size:11.5px;' }, res.route));
			}
			return body;
		}

		var kpiBoundBar = E('div', { 'class': 'npup-bar-fill', style: 'width:0%;background:var(--npup-ok);' });
		var kpiBoundSub = E('div', { 'class': 'npup-sub' }, '');

		var kpiPendVal = E('div', { 'class': 'npup-kpi' }, '0');
		var kpiPendBar = E('div', { 'class': 'npup-bar-fill', style: 'width:0%;background:var(--npup-pri);' });
		var kpiPendSub = E('div', { 'class': 'npup-sub' }, '');

		var kpiRateVal = E('div', { 'class': 'npup-kpi' }, '0');
		var kpiRateSub = E('div', { 'class': 'npup-sub' }, '');

		var kpiHealthVal = E('div', { 'class': 'npup-kpi', style: 'font-size:17px;' }, _('正常'));
		var kpiHealthSub = E('div', { 'class': 'npup-sub' }, '');

		var chartWrap = E('div', {});
		var chartRangeEl = E('span', { 'class': 'npup-sub npup-mono' }, '');

		function updateLivePanel(st) {
			if (!st || typeof st !== 'object')
				return;
			var now = Date.now();
			var maxFlows = Number(st.policy_max_flows) || 2048;
			var bound = Number(st.policy_bound) || 0;
			var pending = Number(st.policy_pending) || 0;
			var cand = Number(st.policy_candidates) || 0;
			var removed = Number(st.policy_removed) || 0;
			var fallback = Number(st.policy_fallback) || 0;
			var collisions = Number(st.policy_collisions) || 0;
			var commitErr = Number(st.policy_commit_errors) || 0;

			var newRate = 0;
			var deltaFallback = 0;
			var deltaCollisions = 0;
			var deltaCommitErr = 0;
			var deltaOffloaded = 0;

			if (liveState.prev && liveState.prevTs > 0 && now > liveState.prevTs) {
				var dt = Math.max((now - liveState.prevTs) / 1000, 0.5);
				var dCand = Math.max(0, cand - (Number(liveState.prev.policy_candidates) || 0));
				var dRem = Math.max(0, removed - (Number(liveState.prev.policy_removed) || 0));
				var dBound = Math.max(0, bound - (Number(liveState.prev.policy_bound) || 0));
				newRate = dCand / dt;
				deltaOffloaded = (dRem + dBound) / dt;
				deltaFallback = Math.max(0, fallback - (Number(liveState.prev.policy_fallback) || 0));
				deltaCollisions = Math.max(0, collisions - (Number(liveState.prev.policy_collisions) || 0));
				deltaCommitErr = Math.max(0, commitErr - (Number(liveState.prev.policy_commit_errors) || 0));
			}
			liveState.prev = st;
			liveState.prevTs = now;

			liveState.boundHistory.push(bound);
			liveState.rateHistory.push(newRate);
			if (liveState.boundHistory.length > liveState.maxPoints)
				liveState.boundHistory.shift();
			if (liveState.rateHistory.length > liveState.maxPoints)
				liveState.rateHistory.shift();

			clockEl.textContent = formatClock(new Date(now));

			/* Status badges */
			var ifcRedirect = (st.ifc_redirect_enabled != null) ? Number(st.ifc_redirect_enabled) : Number(st.ifc_enabled || 0);
			var ifcSqmMib = Number(st.ifc_sqm_mib_active || 0);
			if (st.last_error) {
				dotEl.className = 'npup-dot npup-dot-err';
				mainBadgeEl.className = 'npup-badge npup-badge-err';
				mainBadgeEl.textContent = _('最近应用失败');
			} else if (!st.enabled) {
				dotEl.className = 'npup-dot npup-dot-off';
				mainBadgeEl.className = 'npup-badge npup-badge-off';
				mainBadgeEl.textContent = _('策略服务已关闭');
			} else if (!st.ppe_status_available) {
				dotEl.className = 'npup-dot npup-dot-err';
				mainBadgeEl.className = 'npup-badge npup-badge-warn';
				mainBadgeEl.textContent = _('PPe-first 不可用（Linux 回退）');
			} else if (ifcRedirect) {
				dotEl.className = 'npup-dot npup-dot-err';
				mainBadgeEl.className = 'npup-badge npup-badge-err';
				mainBadgeEl.textContent = _('FE IFC 必须关闭（冲突回退）');
			} else if (st.ppe_policy_active) {
				dotEl.className = 'npup-dot npup-dot-live';
				mainBadgeEl.className = 'npup-badge npup-badge-ok';
				mainBadgeEl.textContent = _('PPe-first 硬件加速运行中');
			} else {
				dotEl.className = 'npup-dot npup-dot-off';
				mainBadgeEl.className = 'npup-badge npup-badge-warn';
				mainBadgeEl.textContent = _('PPe-first 待命（无活跃 mark）');
			}

			if (ifcRedirect) {
				ifcBadgeEl.className = 'npup-badge npup-badge-err';
				ifcBadgeEl.textContent = _('FE IFC 开启（冲突）');
			} else if (ifcSqmMib) {
				ifcBadgeEl.className = 'npup-badge npup-badge-ok';
				ifcBadgeEl.textContent = _('FE IFC 只计数（SQM MIB）');
			} else {
				ifcBadgeEl.className = 'npup-badge npup-badge-off';
				ifcBadgeEl.textContent = _('FE IFC 关闭');
			}

			metaBadgesEl.innerHTML = '';
			metaBadgesEl.appendChild(E('span', { 'class': 'npup-badge npup-badge-off npup-mono' },
				_('启用规则 %s/%s').format(st.enabled_rule_count || 0, st.rule_count || 0)));
			if (st.policy_marks > 0) {
				metaBadgesEl.appendChild(E('span', { 'class': 'npup-badge npup-badge-pri npup-mono' },
					'Mark %s'.format(st.policy_active_marks || 'none')));
			}

			/* Card 1: Realtime hardware bound flows */
			var activeSlots = bound + pending;
			var slotPct = Math.min(100, (activeSlots / maxFlows) * 100);
			kpiBoundVal.innerHTML = '';
			kpiBoundVal.appendChild(document.createTextNode(String(bound)));
			kpiBoundVal.appendChild(E('span', { 'class': 'npup-unit' }, _('条')));
			kpiBoundBar.style.width = slotPct.toFixed(1) + '%';
			kpiBoundBar.style.background = slotPct > 85 ? 'var(--npup-warn)' : 'var(--npup-ok)';
			kpiBoundSub.textContent = _('实时 PPE1 硬件直通（槽位占用 %d / %d，%.1f%%）')
				.format(activeSlots, maxFlows, slotPct);

			/* Card 2: Realtime pending flows */
			var pendPct = Math.min(100, (pending / maxFlows) * 100);
			kpiPendVal.innerHTML = '';
			kpiPendVal.appendChild(document.createTextNode(String(pending)));
			kpiPendVal.appendChild(E('span', { 'class': 'npup-unit' }, _('条')));
			kpiPendBar.style.width = pendPct.toFixed(1) + '%';
			kpiPendSub.textContent = _('首包已登记，等待满 2–3 包绑定进硬件');

			/* Card 3: Realtime flow creation rate (last 2s) */
			kpiRateVal.innerHTML = '';
			kpiRateVal.appendChild(document.createTextNode(formatRate(newRate)));
			kpiRateVal.appendChild(E('span', { 'class': 'npup-unit' }, _('流/秒')));
			kpiRateSub.textContent = _('近 2 秒新建速率 · 硬件接管 %s 流/秒')
				.format(formatRate(deltaOffloaded));

			/* Card 4: Realtime health (only live anomalies, no cumulative counters) */
			kpiHealthVal.innerHTML = '';
			if (st.last_error) {
				kpiHealthVal.style.color = 'var(--npup-err)';
				kpiHealthVal.textContent = _('应用错误');
				kpiHealthSub.textContent = st.last_error;
			} else if (ifcRedirect) {
				kpiHealthVal.style.color = 'var(--npup-err)';
				kpiHealthVal.textContent = _('FE IFC 冲突');
				kpiHealthSub.textContent = _('FE IFC 重定向必须关闭才能启用 PPe-first');
			} else if (deltaCommitErr > 0 || deltaCollisions > 0 || deltaFallback > 0) {
				kpiHealthVal.style.color = 'var(--npup-warn)';
				var warns = [];
				if (deltaFallback > 0) warns.push(_('回退 +%d').format(deltaFallback));
				if (deltaCollisions > 0) warns.push(_('冲突 +%d').format(deltaCollisions));
				if (deltaCommitErr > 0) warns.push(_('提交错误 +%d').format(deltaCommitErr));
				kpiHealthVal.textContent = warns.join(' · ');
				kpiHealthSub.textContent = _('近 2 秒出现软转回退或哈希冲突（分片/非 TCP-UDP 属正常）');
			} else if (!st.enabled) {
				kpiHealthVal.style.color = 'var(--npup-muted)';
				kpiHealthVal.textContent = _('未启用');
				kpiHealthSub.textContent = _('开启下方“启用策略服务”并保存应用');
			} else {
				kpiHealthVal.style.color = 'var(--npup-ok)';
				kpiHealthVal.textContent = _('健康 · 0 异常');
				kpiHealthSub.textContent = _('近 2 秒零回退、零冲突 · nft %s')
					.format(st.nft_active ? _('已生效') : _('未加载'));
			}

			/* Sparkline */
			chartWrap.innerHTML = '';
			chartWrap.appendChild(buildSparklineSvg(liveState.boundHistory, liveState.rateHistory));
			var peakBound = Math.max.apply(null, liveState.boundHistory);
			var peakRate = Math.max.apply(null, liveState.rateHistory);
			chartRangeEl.textContent = _('近 60 秒峰值：已绑定 %d 条 · 建流 %s 流/秒')
				.format(peakBound, formatRate(peakRate));
		}

		liveRoot.appendChild(E('style', {}, LIVE_CSS));
		liveRoot.appendChild(E('div', { 'class': 'npup-hdr' }, [
			E('div', { 'class': 'npup-hdr-l' }, [
				dotEl,
				E('span', { 'class': 'npup-title' }, _('PPe-first 实时硬件策略监控')),
				mainBadgeEl,
				ifcBadgeEl,
				metaBadgesEl
			]),
			E('div', { 'class': 'npup-hdr-r' }, [
				clockEl,
				lookupBtn,
				pauseBtn,
				flushBtn
			])
		]));

		liveRoot.appendChild(E('div', { 'class': 'npup-grid' }, [
			E('div', { 'class': 'npup-card' }, [
				E('div', { 'class': 'npup-card-lbl' }, [
					E('span', {}, _('当前已绑定（实时）')),
					E('span', { 'class': 'npup-badge npup-badge-ok' }, 'HW BND')
				]),
				kpiBoundVal,
				E('div', { 'class': 'npup-bar' }, [ kpiBoundBar ]),
				kpiBoundSub
			]),
			E('div', { 'class': 'npup-card' }, [
				E('div', { 'class': 'npup-card-lbl' }, [
					E('span', {}, _('当前待绑定（实时）')),
					E('span', { 'class': 'npup-badge npup-badge-pri' }, 'PENDING')
				]),
				kpiPendVal,
				E('div', { 'class': 'npup-bar' }, [ kpiPendBar ]),
				kpiPendSub
			]),
			E('div', { 'class': 'npup-card' }, [
				E('div', { 'class': 'npup-card-lbl' }, [
					E('span', {}, _('实时新建流速率')),
					E('span', { 'class': 'npup-badge npup-badge-off' }, '2s')
				]),
				kpiRateVal,
				kpiRateSub
			]),
			E('div', { 'class': 'npup-card' }, [
				E('div', { 'class': 'npup-card-lbl' }, [
					E('span', {}, _('实时健康（冲突 / 回退）')),
					E('span', { 'class': 'npup-badge npup-badge-off' }, 'LIVE')
				]),
				kpiHealthVal,
				kpiHealthSub
			])
		]));

		liveRoot.appendChild(E('div', { 'class': 'npup-chart-card' }, [
			E('div', { 'class': 'npup-chart-hdr' }, [
				E('div', { 'class': 'npup-legend' }, [
					E('span', { 'class': 'npup-legend-item' }, [
						E('span', { 'class': 'npup-sw', style: 'background:var(--npup-ok);' }),
						_('实时已绑定流（条）')
					]),
					E('span', { 'class': 'npup-legend-item' }, [
						E('span', { 'class': 'npup-sw', style: 'background:var(--npup-pri);' }),
						_('实时新建速率（流/秒）')
					])
				]),
				chartRangeEl
			]),
			chartWrap
		]));

		updateLivePanel(initialStatus);

		poll.add(function() {
			if (liveState.paused)
				return Promise.resolve();
			return L.resolveDefault(callStatus(), null).then(function(st) {
				if (st)
					updateLivePanel(st);
			});
		}, 2);

		/* --- Configuration Map --- */
		var m = new form.Map('npu_policy', _('PPe-first 路由标记规则'),
			_('PPe-first 模式保持 FE IFC 关闭，仅在新流首包由 Linux nftables 判断 CN 等地址列表。直连规则保持 conntrack 与双向 PPe flowtable；策略路由规则自动绑定去程及 Wi-Fi / 跨 GDM 回程单向 PPe FOE，并自动放行本机管理与旁路由回源防环。拖拽行可调整规则顺序。'));
		var banner = m.section(form.NamedSection, 'settings', 'settings', _('全局策略开关'));
		var o = banner.option(form.Flag, 'enabled', _('启用策略服务'),
			_('固定采用 PPe-first 硬件加速引擎：仅新流首包由 Linux nftables 判断地址列表，成熟流自动由 PPE 硬件直通，零 NPU 核心占用。'));
		o.rmempty = false;

		var s = m.section(form.GridSection, 'rule', _('策略标记规则'),
			_('按从上到下顺序首条命中生效；拖拽行可调整顺序，点击“详情”编辑完整条件与动作。'));
		s.anonymous = false;
		s.addremove = true;
		s.sortable = true;
		s.addbtntitle = _('添加规则');
		s.delbtntitle = _('删除规则');
		s.sectiontitle = function(section_id) {
			var display = uci.get('npu_policy', section_id, 'name');
			return (display && display !== section_id) ? '%s (%s)'.format(display, section_id) : section_id;
		};
		s.renderRowActions = function(section_id) {
			return this.super('renderRowActions', [ section_id, _('详情') ]);
		};

		s.tab('match', _('匹配条件'), _('设置入接口、源/目标地址列表、私网保护、协议和端口范围。'));
		s.tab('action', _('路由动作'), _('选择直连或策略路由，并查看 PPe-first 卸载行为。'));

		o = s.taboption('match', form.Flag, 'enabled', _('启用'));
		o.modalonly = false;
		o.editable = true;
		o.default = '1';
		o.rmempty = false;

		o = s.taboption('match', form.Value, 'name', _('备注名称'));
		o.modalonly = true;
		o.placeholder = _('可选，例如：非 CN 流量走旁路由');
		o.rmempty = true;

		o = s.option(form.DummyValue, '_match_summary', _('匹配摘要'));
		o.modalonly = false;
		o.cfgvalue = function(sid) {
			return ruleMatchSummary(sid);
		};
		o.render = function(option_index, section_id, in_table) {
			return in_table ? this.super('render', [ option_index, section_id, in_table ]) : E([]);
		};

		o = s.option(form.DummyValue, '_action_summary', _('动作摘要'));
		o.modalonly = false;
		o.cfgvalue = function(sid) {
			return ruleActionSummary(sid);
		};
		o.render = function(option_index, section_id, in_table) {
			return in_table ? this.super('render', [ option_index, section_id, in_table ]) : E([]);
		};

		o = s.taboption('match', form.ListValue, 'ingress', _('入接口'),
			_('选择报文进入路由器的网络接口（局域网默认 br-lan）。'));
		o.modalonly = true;
		o.default = 'br-lan';
		o.rmempty = false;
		populateListValue(o, ingressDeviceEntries(devices, configuredIngress));

		o = s.taboption('match', form.ListValue, 'src_list', _('源地址列表'));
		o.modalonly = true;
		o.rmempty = true;
		populateListValue(o, sectionChoiceEntries('address_list', true, configuredSrc));
		o.validate = function(section_id, value) {
			var srcInvert = this.section.formvalue(section_id, 'src_invert');
			if (!value && srcInvert == '1')
				return _('源地址选择“不属于（not in）”时必须指定地址列表');
			return true;
		};

		o = s.taboption('match', form.ListValue, 'src_invert', _('源地址匹配'));
		o.modalonly = true;
		o.value('0', _('属于（in）'));
		o.value('1', _('不属于（not in）'));
		o.default = '0';

		o = s.taboption('match', form.ListValue, 'dst_list', _('目标地址列表'));
		o.modalonly = true;
		o.rmempty = true;
		populateListValue(o, sectionChoiceEntries('address_list', true, configuredDst));
		o.validate = function(section_id, value) {
			var dstInvert = this.section.formvalue(section_id, 'dst_invert');
			if (!value && dstInvert == '1')
				return _('目标地址选择“不属于（not in）”时必须指定地址列表');
			return true;
		};

		o = s.taboption('match', form.ListValue, 'dst_invert', _('目标地址匹配'));
		o.modalonly = true;
		o.value('0', _('属于（in）'));
		o.value('1', _('不属于（not in）'));
		o.default = '0';
		o.validate = function(section_id, value) {
			var srcList = this.section.formvalue(section_id, 'src_list');
			var dstList = this.section.formvalue(section_id, 'dst_list');
			if (value == '1' && !dstList)
				return _('目标地址选择“不属于（not in）”时必须指定地址列表');
			if (value == '1' && !srcList)
				return _('目标 `not in` 规则必须限定来源，请选择源地址列表');
			return true;
		};

		o = s.taboption('match', form.Flag, 'bypass_private', _('自动直连私网与保留地址'),
			_('推荐在“不属于 CN 列表”规则中开启：自动跳过 10.0.0.0/8、172.16.0.0/12、192.168.0.0/16、100.64.0.0/10 等私网/保留段，防止局域网与管理网段被送往旁路由。'));
		o.modalonly = true;
		o.depends({ action: 'route', dst_invert: '1' });
		o.default = '1';
		o.rmempty = true;

		o = s.taboption('match', form.ListValue, 'protocol', _('协议'));
		o.modalonly = true;
		o.value('any', _('任意'));
		o.value('tcp', 'TCP');
		o.value('udp', 'UDP');
		o.default = 'any';

		o = s.taboption('match', form.Value, 'dport_min', _('目标端口下限'));
		o.modalonly = true;
		o.datatype = 'range(0,65535)';
		o.default = '0';
		o.depends('protocol', 'tcp');
		o.depends('protocol', 'udp');

		o = s.taboption('match', form.Value, 'dport_max', _('目标端口上限'));
		o.modalonly = true;
		o.datatype = 'range(0,65535)';
		o.default = '65535';
		o.depends('protocol', 'tcp');
		o.depends('protocol', 'udp');
		o.validate = function(section_id, value) {
			var proto = this.section.formvalue(section_id, 'protocol');
			if (proto != 'tcp' && proto != 'udp')
				return true;
			var minVal = Number(this.section.formvalue(section_id, 'dport_min') || 0);
			var maxVal = Number(value || 65535);
			if (!isNaN(minVal) && !isNaN(maxVal) && minVal > maxVal)
				return _('目标端口上限不能小于下限');
			return true;
		};

		o = s.taboption('action', form.ListValue, 'action', _('动作'));
		o.modalonly = true;
		o.value('direct', _('直连（正常路由 / 双向 PPe flowtable）'));
		o.value('route', _('策略路由（单向 PPe FOE）'));
		o.default = 'direct';
		o.rmempty = false;

		o = s.taboption('action', form.ListValue, 'route', _('目标策略路由'));
		o.modalonly = true;
		o.depends('action', 'route');
		o.rmempty = false;
		populateListValue(o, sectionChoiceEntries('policy_route', false, configuredRoutes, function(sec) {
			var title = sec.name || sec['.name'];
			var detail = [ sec.gateway, sec.mark ].filter(Boolean).join(' / ');
			return detail ? '%s（%s）'.format(title, detail) : title;
		}));

		o = s.taboption('action', form.DummyValue, '_offload', _('卸载行为'));
		o.modalonly = true;
		o.cfgvalue = function(sid) {
			if (uci.get('npu_policy', sid, 'enabled') == '0')
				return _('已禁用');
			var selectedAction = uci.get('npu_policy', sid, 'action') || 'direct';
			if (selectedAction == 'direct')
				return _('直连：不做 notrack，保持正常路由和双向 PPe flowtable');
			var route = uci.get('npu_policy', sid, 'route');
			if (!route)
				return _('仅回退：未选择策略路由');
			if (!initialStatus.ppe_status_available)
				return _('仅回退：PPe-first 状态不可用');
			var initIfcRedirect = (initialStatus.ifc_redirect_enabled != null) ? Number(initialStatus.ifc_redirect_enabled) : Number(initialStatus.ifc_enabled || 0);
			if (initIfcRedirect)
				return _('仅回退：FE IFC 必须关闭');
			return _('PPe-first 候选：首包由 Linux 判断，成熟 IPv4 TCP/UDP 流自动绑定去程及 Wi-Fi / 跨 GDM 回程单向 PPe FOE；冲突或不受支持时回退 Linux');
		};

		return m.render().then(function(formEl) {
			return E('div', {}, [ liveRoot, formEl ]);
		});
	},

	handleSaveApply: function(ev, mode) {
		return this.handleSave(ev).then(function() {
			document.addEventListener('uci-applied', function() {
				L.resolveDefault(callReload(), { ok: true }).then(function(res) {
					if (res && res.ok === false) {
						ui.addNotification(null, E('p',
							_('策略重载失败：%s').format(res.message || _('未知错误'))), 'warning');
					}
				});
			}, { once: true });
			ui.changes.apply(mode == '0');
		});
	}
});
