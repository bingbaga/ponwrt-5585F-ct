'use strict';
'require view';
'require rpc';
'require ui';
'require poll';

var callGetSqmStatus = rpc.declare({
	object: 'luci.airoha_npu',
	method: 'getSqmStatus',
	expect: {}
});

var callSetSqmConfig = rpc.declare({
	object: 'luci.airoha_npu',
	method: 'setSqmConfig',
	params: [
		'enabled', 'ul_kbps', 'dl_kbps',
		'bulk_pct_idle', 'bulk_pct_game',
		'bt_pct_idle', 'bt_pct_game',
		'bucket_kib', 'game_hold_ms',
		'auto_demote', 'auto_demote_sec',
		'wred', 'wed_ch8_kbps',
		'policy_qos_mode', 'rtt_probe',
		'rtt_thresh_ms', 'dscp_mark', 'ifc_auto', 'wan_if'
	],
	expect: {}
});

var callSetSqmClients = rpc.declare({
	object: 'luci.airoha_npu',
	method: 'setSqmClients',
	params: [ 'clients' ],
	expect: {}
});

var MODE_LABELS = {
	0: '空闲（IDLE）',
	1: '游戏保护（GAME）',
	2: '拥塞调节（CONGESTION）',
	3: 'RTT 升高（RTT）'
};

var REASON_LABELS = {
	0: '—',
	1: '初始化',
	2: '空闲恢复',
	3: '游戏流量活跃',
	4: '高负载拥塞',
	5: 'RTT 抖动',
	6: '已停用'
};

function fmtKbps(v) {
	v = Number(v || 0);
	if (!v) return '0';
	if (v >= 1000) return (v / 1000).toFixed(v % 1000 === 0 ? 0 : 1) + ' Mbps';
	return v + ' kbps';
}

function popcount(n) {
	n = Number(n || 0) >>> 0;
	var c = 0;
	while (n) {
		c += n & 1;
		n >>>= 1;
	}
	return c;
}

function statCell(label, value, id) {
	return E('div', {
		style: 'padding:10px 12px;border:1px solid var(--border-color-low,#ddd);border-radius:6px;background:var(--background-color-low,#fafafa);'
	}, [
		E('div', { style: 'font-size:12px;color:var(--text-color-secondary,#666);margin-bottom:4px;' }, label),
		E('div', { id: id, style: 'font-size:15px;font-weight:600;word-break:break-all;' }, value)
	]);
}

function formRow(label, inputEl, help) {
	return E('div', { class: 'cbi-value' }, [
		E('label', { class: 'cbi-value-title' }, label),
		E('div', { class: 'cbi-value-field' }, [
			inputEl,
			help ? E('div', { class: 'cbi-value-description' }, help) : ''
		])
	]);
}

return view.extend({
	load: function() {
		return callGetSqmStatus();
	},

	updateLive: function(data) {
		var sqm = (data && data.sqm) || {};
		var pb = (data && data.prebind) || {};
		var pol = (data && data.policy) || {};
		var set = function(id, txt) {
			var el = document.getElementById(id);
			if (el) el.textContent = txt;
		};

		var activeText = !data.qos_debugfs_available ? '内核不支持'
			: (sqm.active ? '运行中' : (sqm.enabled ? '已启用（等待同步）' : '已停用'));
		set('sqm-st-active', activeText);
		set('sqm-st-mode', (MODE_LABELS[sqm.mode] || String(sqm.mode || 0)) + ' / ' + (REASON_LABELS[sqm.reason] || '—'));
		set('sqm-st-dl', fmtKbps(sqm.dl_bulk_kbps) + ' / ' + fmtKbps(sqm.dl_bt_kbps));
		set('sqm-st-ul', fmtKbps(sqm.ul_bulk_kbps) + ' / ' + fmtKbps(sqm.ul_bt_kbps));
		set('sqm-st-meter', (sqm.meter_prog_ok || 0) + ' / 失败 ' + (sqm.meter_prog_fail || 0));
		set('sqm-st-foe', (sqm.foe_rewrite_ok || 0) + ' / 恢复 ' + (sqm.foe_restored || 0));
		set('sqm-st-policy', '策略受控 ' + (sqm.policy_flows_shaped || 0) + ' / 退休 ' + (sqm.policy_retires || 0));
		set('sqm-st-clients', '活跃槽位 ' + popcount(sqm.client_limits_active_mask || 0) + ' / 受控流 ' + (sqm.client_flows_limited || 0));
		set('sqm-st-prebind', '已喂入 ' + (pb.fed || 0) + ' / 已解析 ' + (pb.consumed || 0) + ' / 丢包 ' + (pb.dropped || 0));
		set('sqm-st-compat',
			'引擎 ' + (pol.policy_engine || '—') +
			' · marks=' + (pol.policy_marks || 0) +
			' · sqm_sync=' + (pol.sqm_sram_sync || 0) +
			' · ifc_redir=' + (pol.ifc_redirect_enabled || 0) +
			' · ifc_mib=' + (pol.ifc_sqm_mib_active || 0));

		var pre = document.getElementById('sqm-debugfs-raw');
		if (pre) pre.textContent = (data && data.sqm_qos) ? data.sqm_qos : '（/sys/kernel/debug/ppe/sqm_qos 不可读）';
	},

	render: function(initial) {
		var self = this;
		var cfg = (initial && initial.config) || {};
		var fields = {};

		var mkNum = function(key, val, min, max, step) {
			var el = E('input', {
				type: 'number',
				class: 'cbi-input-text',
				min: String(min),
				max: String(max),
				step: String(step || 1),
				value: String(val != null ? val : 0),
				style: 'width:180px;'
			});
			fields[key] = el;
			return el;
		};

		var mkBool = function(key, val) {
			var el = E('input', {
				type: 'checkbox',
				class: 'cbi-input-checkbox'
			});
			el.checked = Number(val) === 1;
			fields[key] = el;
			return el;
		};

		var mkSelect = function(key, val, opts) {
			var el = E('select', { class: 'cbi-input-select', style: 'min-width:280px;' },
				opts.map(function(o) {
					var opt = E('option', { value: String(o[0]) }, o[1]);
					if (String(val) === String(o[0])) opt.selected = true;
					return opt;
				})
			);
			fields[key] = el;
			return el;
		};

		var wanInput = E('input', {
			type: 'text',
			class: 'cbi-input-text',
			placeholder: '留空自动探测默认路由出口',
			value: cfg.wan_if || '',
			style: 'width:220px;'
		});
		fields.wan_if = wanInput;

		var saveBtn = E('button', {
			class: 'cbi-button cbi-button-apply',
			click: ui.createHandlerFn(this, function() {
				var payload = {
					enabled: fields.enabled.checked ? 1 : 0,
					ul_kbps: parseInt(fields.ul_kbps.value, 10) || 0,
					dl_kbps: parseInt(fields.dl_kbps.value, 10) || 0,
					bulk_pct_idle: parseInt(fields.bulk_pct_idle.value, 10) || 95,
					bulk_pct_game: parseInt(fields.bulk_pct_game.value, 10) || 60,
					bt_pct_idle: parseInt(fields.bt_pct_idle.value, 10) || 70,
					bt_pct_game: parseInt(fields.bt_pct_game.value, 10) || 25,
					bucket_kib: parseInt(fields.bucket_kib.value, 10) || 128,
					game_hold_ms: parseInt(fields.game_hold_ms.value, 10) || 3000,
					auto_demote: fields.auto_demote.checked ? 1 : 0,
					auto_demote_sec: parseInt(fields.auto_demote_sec.value, 10) || 3,
					wred: fields.wred.checked ? 1 : 0,
					wed_ch8_kbps: parseInt(fields.wed_ch8_kbps.value, 10) || 0,
					policy_qos_mode: parseInt(fields.policy_qos_mode.value, 10) || 0,
					rtt_probe: fields.rtt_probe.checked ? 1 : 0,
					rtt_thresh_ms: parseInt(fields.rtt_thresh_ms.value, 10) || 15,
					dscp_mark: fields.dscp_mark.checked ? 1 : 0,
					ifc_auto: fields.ifc_auto.checked ? 1 : 0,
					wan_if: (fields.wan_if.value || '').trim()
				};
				if (payload.ifc_auto && payload.auto_demote) {
					ui.addNotification(null, E('p', '保存失败：FE IFC 自动观察与“启用自动降级”互斥，请只开启其中一项。'), 'error');
					return;
				}
				return callSetSqmConfig(
					payload.enabled, payload.ul_kbps, payload.dl_kbps,
					payload.bulk_pct_idle, payload.bulk_pct_game,
					payload.bt_pct_idle, payload.bt_pct_game,
					payload.bucket_kib, payload.game_hold_ms,
					payload.auto_demote, payload.auto_demote_sec,
					payload.wred, payload.wed_ch8_kbps,
					payload.policy_qos_mode, payload.rtt_probe,
					payload.rtt_thresh_ms, payload.dscp_mark,
					payload.ifc_auto, payload.wan_if
				).then(function(res) {
					if (!res || !res.ok) {
						ui.addNotification(null, E('p', '保存失败：' + ((res && res.error) || '未知错误')), 'error');
						return;
					}
					if (res.status) self.updateLive(res.status);
					ui.addNotification(null, E('p', 'NPU QoS 配置已保存并应用。'), 'info');
				}).catch(function(err) {
					ui.addNotification(null, E('p', '调用失败：' + err.message), 'error');
				});
			})
		}, '保存并应用');

		var viewNode = E('div', { class: 'cbi-map' }, [
			E('h2', {}, 'NPU 硬件 QoS / SQM'),
			E('div', { class: 'cbi-map-descr' },
				'基于双核 NPU（Core 4/5）与 QDMA 共享 Meter（64~71）的硬件整形与队列调度，默认与 PPE 策略路由安全共存，不使用 FE IFC 重定向，也不触碰 Core 6（TUN3）。'),

			E('div', { class: 'cbi-section' }, [
				E('h3', {}, '实时状态'),
				E('div', {
					style: 'display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:10px;padding:8px 0;'
				}, [
					statCell('SQM 状态', '—', 'sqm-st-active'),
					statCell('调度模式 / 原因', '—', 'sqm-st-mode'),
					statCell('下行 Bulk / BT 限速', '—', 'sqm-st-dl'),
					statCell('上行 Bulk / BT 限速', '—', 'sqm-st-ul'),
					statCell('Meter 写入', '—', 'sqm-st-meter'),
					statCell('FOE 改写 / 恢复', '—', 'sqm-st-foe'),
					statCell('策略路由协同', '—', 'sqm-st-policy'),
					statCell('客户端硬件限速', '—', 'sqm-st-clients'),
					statCell('Pre-bind 首包环', '—', 'sqm-st-prebind'),
					statCell('兼容性门禁', '—', 'sqm-st-compat')
				])
			]),

			E('div', { class: 'cbi-section' }, [
				E('h3', {}, '基础配置'),
				E('div', { class: 'cbi-section-node' }, [
					formRow('启用 NPU QoS / SQM', mkBool('enabled', cfg.enabled), '开启后会配置 WAN 通道 QDMA 整形并同步下发共享 Meter（关闭时自动恢复默认）'),
					formRow('上行带宽 (kbps)', mkNum('ul_kbps', cfg.ul_kbps, 0, 10000000, 1000), '例如 100000 表示 100 Mbps'),
					formRow('下行带宽 (kbps)', mkNum('dl_kbps', cfg.dl_kbps, 0, 10000000, 1000), '例如 500000 表示 500 Mbps'),
					formRow('策略路由兼容模式', mkSelect('policy_qos_mode', cfg.policy_qos_mode, [
						[0, '完全旁路策略路由 / 非 WAN 表项（默认）'],
						[1, '仅调队列 / 限速，绝不改通道与出口']
					]), '控制命中 PPE 策略路由送往旁路由的流量如何参与 SQM'),
					formRow('WAN 接口', wanInput, '可填物理口或逻辑口，留空则按默认路由自动探测'),
					formRow('启用硬件 WRED', mkBool('wred', cfg.wred), '关闭 SQM 时自动恢复 QDMA 原有 WRED 寄存器值'),
					formRow('2.4G WED 通道 8 TCP 限速 (kbps)', mkNum('wed_ch8_kbps', cfg.wed_ch8_kbps, 0, 10000000, 1000), '0 为不启用；用于防止 2.4GHz 批量下载阻塞交互流量')
				])
			]),

			E('div', { class: 'cbi-section' }, [
				E('h3', {}, '高级调度参数'),
				E('div', { class: 'cbi-section-node' }, [
					formRow('空闲时 Bulk 比例 (%)', mkNum('bulk_pct_idle', cfg.bulk_pct_idle, 1, 100)),
					formRow('游戏时 Bulk 比例 (%)', mkNum('bulk_pct_game', cfg.bulk_pct_game, 1, 100)),
					formRow('空闲时 BT 比例 (%)', mkNum('bt_pct_idle', cfg.bt_pct_idle, 1, 100)),
					formRow('游戏时 BT 比例 (%)', mkNum('bt_pct_game', cfg.bt_pct_game, 1, 100)),
					formRow('令牌桶突发 (KiB)', mkNum('bucket_kib', cfg.bucket_kib, 4, 4096)),
					formRow('游戏保护保持时间 (ms)', mkNum('game_hold_ms', cfg.game_hold_ms, 0, 60000, 100)),
					formRow('启用自动降级', mkBool('auto_demote', cfg.auto_demote)),
					formRow('自动降级时长 (s)', mkNum('auto_demote_sec', cfg.auto_demote_sec, 1, 600)),
					formRow('启用 RTT 探针标志', mkBool('rtt_probe', cfg.rtt_probe)),
					formRow('RTT 抖动阈值 (ms)', mkNum('rtt_thresh_ms', cfg.rtt_thresh_ms, 1, 1000)),
					formRow('启用 DSCP 标记标志', mkBool('dscp_mark', cfg.dscp_mark)),
					formRow('启用 FE IFC 自动观察（TCAM 80/81，只计数）', mkBool('ifc_auto', cfg.ifc_auto), '实验性选项，默认关闭；使用独立 TCAM 80/81 与 MIB 30/31，不干扰 Core 6 隧道（50~79）或策略路由。与“启用自动降级”互斥；若硬件拒绝或读回异常将自动回滚隔离。')
				])
			]),

			E('div', { class: 'cbi-page-actions' }, [ saveBtn ]),

			this.buildClientSection((initial && initial.client_limits) || []),

			E('div', { class: 'cbi-section' }, [
				E('h3', {}, 'QDMA 硬件通道与队列计数（debugfs）'),
				E('pre', {
					id: 'sqm-debugfs-raw',
					style: 'padding:10px 12px;border:1px solid var(--border-color-low,#ddd);border-radius:6px;background:var(--background-color-low,#f6f6f6);overflow-x:auto;font-size:12px;'
				}, '加载中…')
			])
		]);

		this.updateLive(initial || {});

		poll.add(function() {
			return callGetSqmStatus().then(function(data) {
				self.updateLive(data);
			}).catch(function() {});
		}, 3);

		return viewNode;
	},

	buildClientSection: function(initialClients) {
		var self = this;
		var tbody = E('tbody', {});
		var rows = [];

		var addRow = function(item) {
			if (rows.length >= 27) {
				ui.addNotification(null, E('p', '最多支持 27 条客户端限速规则（TRTCM Meter 72~125）。'), 'warning');
				return;
			}
			item = item || { enabled: 1, ip: '', ul_kbps: 0, dl_kbps: 0, comment: '' };
			var enEl = E('input', { type: 'checkbox', class: 'cbi-input-checkbox' });
			enEl.checked = Number(item.enabled) === 1;
			var ipEl = E('input', { type: 'text', class: 'cbi-input-text', placeholder: '192.168.99.x', value: item.ip || '', style: 'width:150px;' });
			var ulEl = E('input', { type: 'number', class: 'cbi-input-text', min: '0', max: '10000000', step: '1000', value: String(item.ul_kbps || 0), style: 'width:120px;' });
			var dlEl = E('input', { type: 'number', class: 'cbi-input-text', min: '0', max: '10000000', step: '1000', value: String(item.dl_kbps || 0), style: 'width:120px;' });
			var cmtEl = E('input', { type: 'text', class: 'cbi-input-text', placeholder: '备注（可选）', value: item.comment || '', style: 'width:160px;' });
			var entry = { enabled: enEl, ip: ipEl, ul_kbps: ulEl, dl_kbps: dlEl, comment: cmtEl };
			var tr = E('tr', { class: 'tr' }, [
				E('td', { class: 'td' }, enEl),
				E('td', { class: 'td' }, ipEl),
				E('td', { class: 'td' }, ulEl),
				E('td', { class: 'td' }, dlEl),
				E('td', { class: 'td' }, cmtEl),
				E('td', { class: 'td' }, E('button', {
					class: 'cbi-button cbi-button-remove',
					click: function() {
						var idx = rows.indexOf(entry);
						if (idx >= 0) rows.splice(idx, 1);
						if (tr.parentNode) tr.parentNode.removeChild(tr);
					}
				}, '删除'))
			]);
			rows.push(entry);
			tbody.appendChild(tr);
		};

		(initialClients || []).forEach(addRow);

		var addBtn = E('button', {
			class: 'cbi-button cbi-button-add',
			click: function() { addRow(); }
		}, '添加客户端');

		var saveClBtn = E('button', {
			class: 'cbi-button cbi-button-apply',
			style: 'margin-left:8px;',
			click: ui.createHandlerFn(this, function() {
				var list = rows.map(function(r) {
					return {
						enabled: r.enabled.checked ? 1 : 0,
						ip: (r.ip.value || '').trim(),
						ul_kbps: parseInt(r.ul_kbps.value, 10) || 0,
						dl_kbps: parseInt(r.dl_kbps.value, 10) || 0,
						comment: (r.comment.value || '').trim()
					};
				});
				return callSetSqmClients(list).then(function(res) {
					if (!res || !res.ok) {
						ui.addNotification(null, E('p', '保存客户端限速失败：' + ((res && res.error) || '未知错误')), 'error');
						return;
					}
					if (res.status) self.updateLive(res.status);
					ui.addNotification(null, E('p', '客户端 IP 限速已保存并下发至 NPU（需启用上方 NPU QoS 总开关后生效）。'), 'info');
				}).catch(function(err) {
					ui.addNotification(null, E('p', '调用失败：' + err.message), 'error');
				});
			})
		}, '保存客户端限速');

		return E('div', { class: 'cbi-section' }, [
			E('h3', {}, '客户端 IP 硬件限速（TRTCM Meter 72~125，最多 27 条）'),
			E('div', { class: 'cbi-section-descr' },
				'按客户端 IPv4 绑定独立上下行硬件令牌桶（QDMA0/QDMA1 同步编程，兼顾主出口与策略路由旁路由，0 表示该方向不限速）。需启用上方“NPU QoS / SQM”总开关后生效；仅想做客户端限速时可将全局上下行设为线路最大值。'),
			E('table', { class: 'table' }, [
				E('tr', { class: 'tr table-titles' }, [
					E('th', { class: 'th' }, '启用'),
					E('th', { class: 'th' }, '客户端 IPv4'),
					E('th', { class: 'th' }, '上行限速 (kbps)'),
					E('th', { class: 'th' }, '下行限速 (kbps)'),
					E('th', { class: 'th' }, '备注'),
					E('th', { class: 'th' }, '操作')
				]),
				tbody
			]),
			E('div', { style: 'padding:10px 0;' }, [ addBtn, saveClBtn ])
		]);
	},

	handleSave: null,
	handleSaveApply: null,
	handleReset: null
});
