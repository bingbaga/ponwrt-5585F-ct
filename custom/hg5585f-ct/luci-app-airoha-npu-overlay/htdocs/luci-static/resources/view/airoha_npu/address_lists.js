'use strict';
'require view';
'require form';
'require uci';
'require ui';
'require rpc';
'require fs';
'require request';

var callReload = rpc.declare({ object: 'luci.npu_policy', method: 'reload' });

var LIST_DIR = '/etc/npu-policy/lists';
var INLINE_UCI_LIMIT = 32;

function parseIpv4ToUint32(ip) {
	var text = String(ip || '').trim();
	var parts = text.split('.');
	if (parts.length !== 4)
		return null;
	var octets = [];
	for (var i = 0; i < 4; i++) {
		if (!/^\d{1,3}$/.test(parts[i]))
			return null;
		var n = Number(parts[i]);
		if (n < 0 || n > 255)
			return null;
		octets.push(n);
	}
	return (((octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]) >>> 0);
}

function uint32ToIpv4(n) {
	return [
		(n >>> 24) & 255,
		(n >>> 16) & 255,
		(n >>> 8) & 255,
		n & 255
	].join('.');
}

function parseCidrItem(raw) {
	var text = String(raw || '').trim();
	if (!text)
		return null;
	var ipPart = text;
	var prefix = 32;
	var slash = text.indexOf('/');
	if (slash >= 0) {
		var parts = text.split('/');
		if (parts.length !== 2 || !/^\d{1,2}$/.test(parts[1]))
			return null;
		ipPart = parts[0];
		prefix = Number(parts[1]);
		if (isNaN(prefix) || prefix < 0 || prefix > 32)
			return null;
	}
	var ipNum = parseIpv4ToUint32(ipPart);
	if (ipNum === null)
		return null;
	var mask = prefix === 0 ? 0 : ((0xffffffff << (32 - prefix)) >>> 0);
	var start = (ipNum & mask) >>> 0;
	var hostMask = prefix === 0 ? 0xffffffff : (prefix === 32 ? 0 : ((0xffffffff >>> prefix) >>> 0));
	var end = (start | hostMask) >>> 0;
	var cidr = uint32ToIpv4(start) + '/' + prefix;
	var rangeText = prefix === 32 ? uint32ToIpv4(start) : (uint32ToIpv4(start) + ' ~ ' + uint32ToIpv4(end));
	return {
		cidr: cidr,
		start: start,
		end: end,
		prefix: prefix,
		rangeText: rangeText
	};
}

function sortAndDedupItems(rawItems) {
	var seen = {};
	var out = [];
	var dupCount = 0;
	for (var i = 0; i < rawItems.length; i++) {
		var item = rawItems[i];
		if (!item)
			continue;
		if (seen[item.cidr]) {
			dupCount++;
			continue;
		}
		seen[item.cidr] = true;
		out.push(item);
	}
	out.sort(function(a, b) {
		if (a.start !== b.start)
			return a.start - b.start;
		return a.prefix - b.prefix;
	});
	return { items: out, dupCount: dupCount };
}

function preParseText(text) {
	var lines = String(text || '').split(/\r?\n/);
	var parsed = [];
	var ipv6Count = 0;
	var invalidCount = 0;
	var invalidSamples = [];

	for (var i = 0; i < lines.length; i++) {
		var line = lines[i].replace(/#.*/, '').trim();
		if (!line)
			continue;
		if (line.indexOf(':') >= 0) {
			ipv6Count++;
			continue;
		}
		var item = parseCidrItem(line);
		if (!item) {
			invalidCount++;
			if (invalidSamples.length < 5)
				invalidSamples.push(_('第 %d 行：%s').format(i + 1, line));
			continue;
		}
		parsed.push(item);
	}

	var deduped = sortAndDedupItems(parsed);
	return {
		items: deduped.items,
		dupCount: deduped.dupCount,
		ipv6Count: ipv6Count,
		invalidCount: invalidCount,
		invalidSamples: invalidSamples
	};
}

function parsePartialPrefixRange(query) {
	var cleaned = query.replace(/\.+$/, '');
	if (!cleaned || cleaned.indexOf('/') >= 0)
		return null;
	var parts = cleaned.split('.');
	if (parts.length < 1 || parts.length > 3)
		return null;
	var octets = [];
	for (var i = 0; i < parts.length; i++) {
		if (!/^\d{1,3}$/.test(parts[i]))
			return null;
		var n = Number(parts[i]);
		if (n < 0 || n > 255)
			return null;
		octets.push(n);
	}
	var lo = octets.slice();
	var hi = octets.slice();
	while (lo.length < 4) {
		lo.push(0);
		hi.push(255);
	}
	var start = (((lo[0] << 24) | (lo[1] << 16) | (lo[2] << 8) | lo[3]) >>> 0);
	var end = (((hi[0] << 24) | (hi[1] << 16) | (hi[2] << 8) | hi[3]) >>> 0);
	return { start: start, end: end };
}

function filterItems(items, rawQuery) {
	var q = String(rawQuery || '').trim();
	if (!q) {
		return items.map(function(item, idx) {
			return { item: item, origIndex: idx, reason: '' };
		});
	}

	var exactIp = parseIpv4ToUint32(q);
	var exactCidr = (q.indexOf('/') >= 0) ? parseCidrItem(q) : null;
	var partialRange = (exactIp === null && !exactCidr) ? parsePartialPrefixRange(q) : null;
	var qLower = q.toLowerCase();
	var results = [];

	for (var i = 0; i < items.length; i++) {
		var item = items[i];
		var reason = '';

		if (exactIp !== null) {
			if (item.start <= exactIp && exactIp <= item.end) {
				reason = item.prefix === 32
					? _('精确命中')
					: _('命中段（包含 %s）').format(q);
			}
		} else if (exactCidr !== null) {
			if (item.start <= exactCidr.end && exactCidr.start <= item.end) {
				if (item.start === exactCidr.start && item.prefix === exactCidr.prefix)
					reason = _('精确命中');
				else if (item.start <= exactCidr.start && item.end >= exactCidr.end)
					reason = _('包含查询段');
				else if (exactCidr.start <= item.start && exactCidr.end >= item.end)
					reason = _('位于查询段内');
				else
					reason = _('与查询段重叠');
			} else if (item.cidr.indexOf(q) >= 0) {
				reason = _('关键字匹配');
			}
		} else {
			var subMatch = item.cidr.toLowerCase().indexOf(qLower) >= 0 ||
				item.rangeText.toLowerCase().indexOf(qLower) >= 0;
			var rangeMatch = partialRange &&
				(item.start <= partialRange.end && partialRange.start <= item.end);
			if (subMatch && rangeMatch)
				reason = _('匹配前缀与网段');
			else if (subMatch)
				reason = _('模糊匹配');
			else if (rangeMatch)
				reason = _('覆盖前缀 %s').format(q);
		}

		if (reason)
			results.push({ item: item, origIndex: i, reason: reason });
	}
	return results;
}

function sanitizeListFilename(sectionId) {
	var safe = String(sectionId || 'list').replace(/[^A-Za-z0-9_-]/g, '_');
	if (!safe)
		safe = 'list';
	return safe + '.txt';
}

function uploadListFile(targetPath, content) {
	var baseName = targetPath.split('/').pop();
	var data = new FormData();
	data.append('sessionid', rpc.getSessionID());
	data.append('filename', targetPath);
	data.append('filedata', new Blob([ content ], { type: 'text/plain' }), baseName);
	return request.post(L.env.cgi_base + '/cgi-upload', data).then(function(res) {
		var reply = res.json();
		if (L.isObject(reply) && reply.failure)
			throw new Error(reply.failure[1] || reply.failure[0] || _('文件写入失败'));
		return reply;
	});
}

function readListFile(path) {
	if (!path)
		return Promise.resolve('');
	return fs.read_direct(path, 'text').catch(function() {
		return L.resolveDefault(fs.read(path), '');
	});
}

function sectionTitleLabel(section_id) {
	var display = uci.get('npu_policy', section_id, 'name');
	if (display && display !== section_id)
		return '%s (%s)'.format(display, section_id);
	return section_id;
}

function listSummary(section_id) {
	var entries = uci.get('npu_policy', section_id, 'entry');
	var manualCount = Array.isArray(entries) ? entries.filter(Boolean).length : (entries ? 1 : 0);
	var srcFile = uci.get('npu_policy', section_id, 'source_file') || '';
	var baseName = srcFile ? srcFile.split('/').pop() : '';
	var storedCount = Number(uci.get('npu_policy', section_id, 'entry_count') || 0);

	if (baseName) {
		var total = storedCount > 0 ? storedCount : manualCount;
		if (total > 0)
			return _('共 %d 条 IPv4（已预解析：%s）').format(total, baseName);
		return _('文件：%s（点击“详情”分页预览/搜索）').format(baseName);
	}
	if (manualCount > 0)
		return _('共 %d 条 IPv4').format(manualCount);
	return _('空列表（点击“详情”手工添加或导入）');
}

function findReferencingRules(listId) {
	return uci.sections('npu_policy', 'rule').filter(function(sec) {
		return sec.src_list == listId || sec.dst_list == listId;
	}).map(function(sec) {
		return sec.name || sec['.name'];
	});
}

var CBIAddressListEditor = form.Value.extend({
	__init__: function() {
		this.super('__init__', arguments);
		this._states = {};
	},

	_getState: function(section_id) {
		if (!this._states[section_id]) {
			this._states[section_id] = {
				loaded: false,
				dirty: false,
				rev: 0,
				items: [],
				query: '',
				page: 1,
				pageSize: 20,
				noticeType: '',
				noticeText: ''
			};
		}
		return this._states[section_id];
	},

	cfgvalue: function(section_id) {
		return 'v:0';
	},

	formvalue: function(section_id) {
		var st = this._getState(section_id);
		return 'v:' + st.rev;
	},

	validate: function(section_id) {
		return true;
	},

	write: function(section_id) {
		var st = this._getState(section_id);
		if (!st.dirty)
			return Promise.resolve();

		var cidrs = st.items.map(function(it) { return it.cidr; });
		var nowTs = String(Math.floor(Date.now() / 1000));

		if (cidrs.length <= INLINE_UCI_LIMIT) {
			if (cidrs.length > 0)
				uci.set('npu_policy', section_id, 'entry', cidrs);
			else
				uci.unset('npu_policy', section_id, 'entry');
			uci.unset('npu_policy', section_id, 'source_file');
			uci.set('npu_policy', section_id, 'entry_count', String(cidrs.length));
			uci.set('npu_policy', section_id, 'updated_at', nowTs);
			st.dirty = false;
			return Promise.resolve();
		}

		var targetPath = LIST_DIR + '/' + sanitizeListFilename(section_id);
		var payload = cidrs.join('\n') + '\n';
		return uploadListFile(targetPath, payload).then(function() {
			uci.unset('npu_policy', section_id, 'entry');
			uci.set('npu_policy', section_id, 'source_file', targetPath);
			uci.set('npu_policy', section_id, 'entry_count', String(cidrs.length));
			uci.set('npu_policy', section_id, 'updated_at', nowTs);
			st.dirty = false;
		});
	},

	remove: function(section_id) {
		return Promise.resolve();
	},

	renderWidget: function(section_id) {
		var self = this;
		this._states[section_id] = {
			loaded: false,
			dirty: false,
			rev: 0,
			items: [],
			query: '',
			page: 1,
			pageSize: 20,
			noticeType: '',
			noticeText: ''
		};
		var st = this._states[section_id];

		var noticeEl = E('div', { style: 'margin:6px 0;font-size:12px;' });
		var statsEl = E('div', { style: 'margin:6px 0;color:#555;font-size:12px;display:flex;flex-wrap:wrap;gap:8px;align-items:center;justify-content:space-between;' });
		var tableWrap = E('div', { style: 'max-height:360px;overflow-y:auto;border:1px solid #ddd;border-radius:4px;' });
		var pagerEl = E('div', { style: 'margin-top:8px;display:flex;flex-wrap:wrap;gap:8px;align-items:center;justify-content:space-between;' });

		var addInput = E('input', {
			type: 'text',
			'class': 'cbi-input-text',
			style: 'width:220px;',
			placeholder: _('添加单条，例如 192.168.99.0/24 或 1.1.1.1')
		});

		var searchInput = E('input', {
			type: 'text',
			'class': 'cbi-input-text',
			style: 'width:320px;max-width:100%;',
			value: st.query,
			placeholder: _('模糊搜索或输入 IP/CIDR（如 192.168.1.1 匹配所属段）')
		});

		var pageSizeSelect = E('select', { 'class': 'cbi-input-select', style: 'width:auto;' }, [
			E('option', { value: '20', selected: st.pageSize === 20 ? '' : null }, _('20 条/页')),
			E('option', { value: '50', selected: st.pageSize === 50 ? '' : null }, _('50 条/页')),
			E('option', { value: '100', selected: st.pageSize === 100 ? '' : null }, _('100 条/页'))
		]);

		var fileInput = E('input', {
			type: 'file',
			accept: '.txt,.cidr,.list,text/plain',
			style: 'display:none;'
		});

		var pasteWrap = E('div', { style: 'display:none;margin:8px 0;padding:8px;background:#f8f9fa;border:1px solid #ddd;border-radius:4px;' });
		var pasteArea = E('textarea', {
			'class': 'cbi-input-textarea',
			rows: 6,
			style: 'width:100%;font-family:monospace;',
			placeholder: _('每行粘贴一个 IPv4 或 CIDR，自动忽略 # 注释、空行与 IPv6。点击下方按钮将预解析并完全替换原有列表。')
		});

		function setNotice(type, text) {
			st.noticeType = type;
			st.noticeText = text;
			noticeEl.innerHTML = '';
			if (!text)
				return;
			var color = type === 'error' ? '#c0392b' : (type === 'warning' ? '#b76e00' : '#1b6e35');
			var bg = type === 'error' ? '#fdecea' : (type === 'warning' ? '#fff8e6' : '#edf7f0');
			noticeEl.appendChild(E('div', {
				style: 'padding:6px 10px;border-radius:4px;border:1px solid ' + color + ';background:' + bg + ';color:' + color + ';'
			}, text));
		}

		function applyReplaceFromText(rawText, sourceLabel) {
			var parsed = preParseText(rawText);
			if (!parsed.items.length) {
				var errMsg = _('未解析出任何有效 IPv4/CIDR 条目（忽略 IPv6 %d 条，非法 %d 条），原列表未改动。')
					.format(parsed.ipv6Count, parsed.invalidCount);
				if (parsed.invalidSamples.length)
					errMsg += ' ' + parsed.invalidSamples.join('；');
				setNotice('error', errMsg);
				return;
			}
			st.items = parsed.items;
			st.dirty = true;
			st.rev++;
			st.page = 1;
			var msg = _('已从%s预解析并替换原列表：有效 IPv4 CIDR %d 条（去重 %d 条，忽略 IPv6 %d 条，跳过非法 %d 条）。点击“保存”与“保存并应用”生效。')
				.format(sourceLabel, parsed.items.length, parsed.dupCount, parsed.ipv6Count, parsed.invalidCount);
			if (parsed.invalidSamples.length)
				msg += ' [' + parsed.invalidSamples.join('；') + ']';
			setNotice(parsed.invalidCount > 0 ? 'warning' : 'info', msg);
			renderTable();
		}

		function renderTable() {
			var matches = filterItems(st.items, st.query);
			var total = st.items.length;
			var matched = matches.length;
			var totalPages = Math.max(1, Math.ceil(matched / st.pageSize));
			if (st.page > totalPages)
				st.page = totalPages;
			if (st.page < 1)
				st.page = 1;

			var startIdx = (st.page - 1) * st.pageSize;
			var pageSlice = matches.slice(startIdx, startIdx + st.pageSize);

			statsEl.innerHTML = '';
			statsEl.appendChild(E('span', {},
				st.query
					? _('总计 %d 条 · 匹配 %d 条 · 第 %d / %d 页').format(total, matched, st.page, totalPages)
					: _('总计 %d 条 IPv4 CIDR · 第 %d / %d 页（%s）').format(
						total, st.page, totalPages,
						total > INLINE_UCI_LIMIT
							? _('保存时自动写入预解析列表文件 %s').format(sanitizeListFilename(section_id))
							: _('保存时直接存入 UCI')
					)
			));

			tableWrap.innerHTML = '';
			var rows = [
				E('tr', { 'class': 'tr table-titles' }, [
					E('th', { 'class': 'th', style: 'width:52px;' }, '#'),
					E('th', { 'class': 'th' }, _('IPv4 / CIDR')),
					E('th', { 'class': 'th' }, _('地址范围')),
					st.query ? E('th', { 'class': 'th' }, _('匹配分析')) : E([]),
					E('th', { 'class': 'th right', style: 'width:76px;' }, _('操作'))
				])
			];

			if (!pageSlice.length) {
				rows.push(E('tr', { 'class': 'tr placeholder' }, [
					E('td', { 'class': 'td', colspan: st.query ? 5 : 4, style: 'text-align:center;padding:16px;color:#777;' },
						total === 0
							? _('当前列表为空，请手工添加或点击上方“导入文件并替换”。')
							: _('未找到匹配 “%s” 的网段。').format(st.query))
				]));
			} else {
				pageSlice.forEach(function(entry, offset) {
					var item = entry.item;
					var delBtn = E('button', {
						type: 'button',
						'class': 'btn cbi-button cbi-button-remove',
						style: 'padding:2px 8px;font-size:12px;',
						click: function() {
							st.items.splice(entry.origIndex, 1);
							st.dirty = true;
							st.rev++;
							setNotice('info', _('已移除 %s，剩余 %d 条。').format(item.cidr, st.items.length));
							renderTable();
						}
					}, _('删除'));

					rows.push(E('tr', { 'class': 'tr cbi-rowstyle-' + ((offset % 2) + 1) }, [
						E('td', { 'class': 'td' }, String(startIdx + offset + 1)),
						E('td', { 'class': 'td', style: 'font-family:monospace;font-weight:600;' }, item.cidr),
						E('td', { 'class': 'td', style: 'font-family:monospace;color:#555;' }, item.rangeText),
						st.query
							? E('td', { 'class': 'td', style: 'color:#1b6e35;font-size:12px;' }, entry.reason)
							: E([]),
						E('td', { 'class': 'td right' }, [ delBtn ])
					]));
				});
			}

			tableWrap.appendChild(E('table', { 'class': 'table cbi-section-table', style: 'margin:0;width:100%;' }, rows));

			pagerEl.innerHTML = '';
			var prevBtn = E('button', {
				type: 'button',
				'class': 'btn cbi-button',
				disabled: st.page <= 1 ? '' : null,
				click: function() { st.page--; renderTable(); }
			}, _('上一页'));
			var nextBtn = E('button', {
				type: 'button',
				'class': 'btn cbi-button',
				disabled: st.page >= totalPages ? '' : null,
				click: function() { st.page++; renderTable(); }
			}, _('下一页'));
			var jumpInput = E('input', {
				type: 'number',
				min: 1,
				max: totalPages,
				value: st.page,
				'class': 'cbi-input-text',
				style: 'width:68px;text-align:center;'
			});
			var jumpBtn = E('button', {
				type: 'button',
				'class': 'btn cbi-button',
				click: function() {
					var target = parseInt(jumpInput.value, 10);
					if (!isNaN(target)) {
						st.page = Math.max(1, Math.min(totalPages, target));
						renderTable();
					}
				}
			}, _('跳转'));

			pagerEl.appendChild(E('div', { style: 'display:flex;gap:6px;align-items:center;' }, [
				prevBtn,
				E('span', { style: 'font-size:12px;' }, '%d / %d'.format(st.page, totalPages)),
				nextBtn
			]));
			pagerEl.appendChild(E('div', { style: 'display:flex;gap:6px;align-items:center;' }, [
				E('span', { style: 'font-size:12px;' }, _('跳至')),
				jumpInput,
				jumpBtn
			]));
		}

		fileInput.addEventListener('change', function() {
			var file = fileInput.files && fileInput.files[0];
			if (!file)
				return;
			var reader = new FileReader();
			reader.onload = function() {
				applyReplaceFromText(reader.result || '', _('文件 %s ').format(file.name));
				fileInput.value = '';
			};
			reader.onerror = function() {
				setNotice('error', _('读取本地文件失败：%s').format(file.name));
				fileInput.value = '';
			};
			reader.readAsText(file);
		});

		var importFileBtn = E('button', {
			type: 'button',
			'class': 'btn cbi-button cbi-button-action',
			click: function() { fileInput.click(); }
		}, _('导入文件并替换'));

		var togglePasteBtn = E('button', {
			type: 'button',
			'class': 'btn cbi-button',
			click: function() {
				pasteWrap.style.display = pasteWrap.style.display === 'none' ? 'block' : 'none';
			}
		}, _('粘贴批量替换'));

		var applyPasteBtn = E('button', {
			type: 'button',
			'class': 'btn cbi-button cbi-button-apply',
			click: function() {
				applyReplaceFromText(pasteArea.value, _('粘贴文本'));
				pasteWrap.style.display = 'none';
			}
		}, _('解析并替换原列表'));

		var clearAllBtn = E('button', {
			type: 'button',
			'class': 'btn cbi-button cbi-button-reset',
			click: function() {
				if (!st.items.length)
					return;
				st.items = [];
				st.dirty = true;
				st.rev++;
				st.page = 1;
				setNotice('warning', _('已清空当前列表（点击“保存”生效）。'));
				renderTable();
			}
		}, _('清空全部'));

		function addSingleEntry() {
			var item = parseCidrItem(addInput.value);
			if (!item) {
				setNotice('error', _('请输入合法的 IPv4 或 CIDR，例如 192.168.99.0/24 或 192.168.99.50'));
				return;
			}
			var merged = sortAndDedupItems(st.items.concat([ item ]));
			if (merged.dupCount > 0) {
				setNotice('warning', _('%s 已存在于列表中。').format(item.cidr));
				return;
			}
			st.items = merged.items;
			st.dirty = true;
			st.rev++;
			addInput.value = '';
			setNotice('info', _('已添加 %s，当前共 %d 条。').format(item.cidr, st.items.length));
			renderTable();
		}

		var addBtn = E('button', {
			type: 'button',
			'class': 'btn cbi-button cbi-button-add',
			click: addSingleEntry
		}, _('添加'));

		addInput.addEventListener('keydown', function(ev) {
			if (ev.key === 'Enter') {
				ev.preventDefault();
				addSingleEntry();
			}
		});

		searchInput.addEventListener('input', function() {
			st.query = searchInput.value;
			st.page = 1;
			renderTable();
		});

		var clearSearchBtn = E('button', {
			type: 'button',
			'class': 'btn cbi-button',
			click: function() {
				searchInput.value = '';
				st.query = '';
				st.page = 1;
				renderTable();
			}
		}, _('清除搜索'));

		pageSizeSelect.addEventListener('change', function() {
			st.pageSize = parseInt(pageSizeSelect.value, 10) || 20;
			st.page = 1;
			renderTable();
		});

		pasteWrap.appendChild(pasteArea);
		pasteWrap.appendChild(E('div', { style: 'margin-top:6px;display:flex;gap:8px;' }, [
			applyPasteBtn,
			E('button', {
				type: 'button',
				'class': 'btn cbi-button',
				click: function() { pasteWrap.style.display = 'none'; }
			}, _('取消'))
		]));

		var rootEl = E('div', { style: 'width:100%;' }, [
			fileInput,
			E('div', { style: 'display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:8px;' }, [
				importFileBtn,
				togglePasteBtn,
				clearAllBtn
			]),
			pasteWrap,
			E('div', { style: 'display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:8px;' }, [
				addInput,
				addBtn
			]),
			noticeEl,
			E('div', { style: 'display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin:8px 0;' }, [
				searchInput,
				clearSearchBtn,
				pageSizeSelect
			]),
			statsEl,
			tableWrap,
			pagerEl
		]);

		if (!st.loaded) {
			tableWrap.appendChild(E('div', { style: 'padding:16px;text-align:center;color:#666;' }, _('正在加载并预解析地址条目…')));
			var uciEntries = uci.get('npu_policy', section_id, 'entry');
			var manualLines = Array.isArray(uciEntries) ? uciEntries : (uciEntries ? [ uciEntries ] : []);
			var srcFile = uci.get('npu_policy', section_id, 'source_file') || '';
			readListFile(srcFile).then(function(fileText) {
				var combined = manualLines.join('\n') + (fileText ? ('\n' + fileText) : '');
				var parsed = preParseText(combined);
				st.items = parsed.items;
				st.loaded = true;
				if (st.noticeText)
					setNotice(st.noticeType, st.noticeText);
				renderTable();
			});
		} else {
			if (st.noticeText)
				setNotice(st.noticeType, st.noticeText);
			renderTable();
		}

		return rootEl;
	}
});

return view.extend({
	load: function() {
		return uci.load('npu_policy');
	},

	render: function() {
		var m = new form.Map('npu_policy', _('地址列表'),
			_('用命名 IPv4 前缀组给策略规则做条件判断。导入的文件会自动预解析并替换原列表，大列表保存在 /etc/npu-policy/lists 并随保配置刷机自动保留。'));
		var s = m.section(form.GridSection, 'address_list', _('地址列表'),
			_('点击“详情”分页预览、按 IP/网段模糊搜索（例如输入 192.168.1.1 匹配所属网段）、手工增删或导入文件替换列表。'));
		s.anonymous = false;
		s.addremove = true;
		s.addbtntitle = _('添加地址列表');
		s.delbtntitle = _('删除地址列表');
		s.sectiontitle = function(section_id) {
			return sectionTitleLabel(section_id);
		};
		s.renderRowActions = function(section_id) {
			return this.super('renderRowActions', [ section_id, _('详情') ]);
		};
		s.handleRemove = function(section_id, ev) {
			var refs = findReferencingRules(section_id);
			if (refs.length) {
				ui.addNotification(null, E('p',
					_('无法删除地址列表：仍被规则 %s 引用，请先在“路由标记规则”中解除引用。').format(refs.join('、'))),
					'warning');
				return Promise.resolve();
			}
			return this.super('handleRemove', [ section_id, ev ]);
		};

		var o = s.option(form.Value, 'name', _('备注名称'));
		o.modalonly = true;
		o.rmempty = true;
		o.placeholder = _('可选，例如：LAN 客户端 / CN 列表（留空直接显示标识名）');

		o = s.option(form.DummyValue, '_summary', _('条目摘要'));
		o.modalonly = false;
		o.cfgvalue = function(section_id) {
			return listSummary(section_id);
		};
		o.render = function(option_index, section_id, in_table) {
			return in_table ? this.super('render', [ option_index, section_id, in_table ]) : E([]);
		};

		o = s.option(CBIAddressListEditor, '_entries', _('IPv4 / CIDR 列表'),
			_('导入文件或粘贴文本会先预解析为规范 IPv4 CIDR 并完全替换原有内容；支持分页预览、单条增删和 IP 归属网段匹配搜索。'));
		o.modalonly = true;

		return m.render();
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
