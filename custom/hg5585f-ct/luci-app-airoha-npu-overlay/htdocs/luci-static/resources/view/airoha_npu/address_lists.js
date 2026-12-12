'use strict';
'require view';
'require form';
'require uci';
'require ui';
'require rpc';

var callReload = rpc.declare({ object: 'luci.npu_policy', method: 'reload' });

function validIpv4(ip) {
	var octets = (ip || '').split('.');
	if (octets.length != 4)
		return false;
	return !octets.some(function(octet) {
		return !/^\d{1,3}$/.test(octet) || Number(octet) > 255;
	});
}

function validIpv4OrCidr(value) {
	var text = (value || '').trim();
	if (!text)
		return true;
	if (text.indexOf('/') < 0)
		return validIpv4(text);
	var parts = text.split('/');
	var prefix = Number(parts[1]);
	if (parts.length != 2 || !/^\d{1,2}$/.test(parts[1]) || isNaN(prefix) || prefix < 0 || prefix > 32)
		return false;
	return validIpv4(parts[0]);
}

function listSummary(section_id) {
	var entries = uci.get('npu_policy', section_id, 'entry');
	var count = Array.isArray(entries) ? entries.filter(Boolean).length : (entries ? 1 : 0);
	var srcFile = uci.get('npu_policy', section_id, 'source_file') || '';
	var baseName = srcFile ? srcFile.split('/').pop() : '';
	var parts = [];
	if (count > 0)
		parts.push(_('手工 %d 条').format(count));
	if (baseName)
		parts.push(_('文件：%s').format(baseName));
	return parts.length ? parts.join(' + ') : _('空列表（请在详情中填写或导入）');
}

function findReferencingRules(listId) {
	return uci.sections('npu_policy', 'rule').filter(function(sec) {
		return sec.src_list == listId || sec.dst_list == listId;
	}).map(function(sec) {
		return sec.name || sec['.name'];
	});
}

return view.extend({
	load: function() {
		return uci.load('npu_policy');
	},

	render: function() {
		var m = new form.Map('npu_policy', _('地址列表'),
			_('用命名 IPv4 前缀组给策略规则做条件判断。导入的文件保存在 /etc/npu-policy/lists 并随保配置刷机自动保留。'));
		var s = m.section(form.GridSection, 'address_list', _('地址列表'),
			_('点击“详情”查看和编辑手工 CIDR 或上传文本列表文件（如 CN IPv4 列表）。'));
		s.anonymous = false;
		s.addremove = true;
		s.addbtntitle = _('添加地址列表');
		s.delbtntitle = _('删除地址列表');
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

		var o = s.option(form.Value, 'name', _('名称'));
		o.rmempty = false;
		o.placeholder = _('例如：LAN 客户端 / CN 列表');

		o = s.option(form.DummyValue, '_summary', _('条目摘要'));
		o.modalonly = false;
		o.cfgvalue = function(section_id) {
			return listSummary(section_id);
		};
		o.render = function(option_index, section_id, in_table) {
			return in_table ? this.super('render', [ option_index, section_id, in_table ]) : E([]);
		};

		s.tab('prefixes', _('CIDR 前缀'),
			_('每行填写一个 IPv4 CIDR 或单个 IPv4（自动按 /32 处理）。若仅使用“文件导入”，此处可留空。'));
		o = s.taboption('prefixes', form.DynamicList, 'entry', _('IPv4 前缀'));
		o.modalonly = true;
		o.placeholder = '192.168.99.0/24';
		o.rmempty = true;
		o.validate = function(section_id, value) {
			if (!value || !String(value).trim())
				return true;
			if (!validIpv4OrCidr(value))
				return _('请输入合法 IPv4 或 CIDR，例如 192.168.99.0/24 或 192.168.99.50');
			return true;
		};

		s.tab('import', _('文件导入'),
			_('可选：上传 CIDR 文本文件（例如 cn-ipv4.txt）。每行一个 IPv4/CIDR，空行、# 注释与 IPv6 行自动忽略，非法 IPv4 会拒绝应用并保留旧规则。'));
		o = s.taboption('import', form.FileUpload, 'source_file', _('CIDR 文件'),
			_('点击“选择文件”上传或选择 /etc/npu-policy/lists 中已有文件；这里不显示目录列表。'));
		o.modalonly = true;
		o.root_directory = '/etc/npu-policy/lists';
		o.browser = false;
		o.enable_upload = true;
		o.enable_remove = true;
		o.enable_download = false;
		o.rmempty = true;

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
