'use strict';
'require view';
'require form';
'require uci';
'require fs';

function reloadPolicy(map) {
	var save = map.save.bind(map);
	map.save = function(cb, silent) {
		return save(cb, silent).then(function() {
			return fs.exec('/etc/init.d/npu-policy', [ 'reload' ]);
		}).then(function(res) {
			if (res && res.code)
				throw new Error((res.stderr || res.stdout || _('策略重载失败')).trim());
		});
	};
}

return view.extend({
	load: function() {
		return uci.load('npu_policy');
	},

	render: function() {
		var m = new form.Map('npu_policy', _('地址列表'),
			_('用命名 IPv4 前缀组给策略规则做条件判断。列表页只显示名称，点击每行的编辑按钮可在详情弹窗中查看和修改前缀。'));
		var s = m.section(form.GridSection, 'address_list', _('地址列表'),
			_('列表只展示名称；CIDR 内容和文件导入位于详情弹窗。'));
		s.anonymous = false;
		s.addremove = true;
		s.addbtntitle = _('添加地址列表');
		s.delbtntitle = _('删除地址列表');
		s.renderRowActions = function(section_id) {
			return this.super('renderRowActions', [ section_id, _('详情') ]);
		};

		var o = s.option(form.Value, 'name', _('名称'));
		o.rmempty = false;
		o.placeholder = _('例如：LAN 客户端');

		o = s.option(form.DynamicList, 'entry', _('IPv4 前缀'));
		o.modalonly = true;
		o.datatype = 'cidr4';
		o.placeholder = '192.168.1.0/24';
		o.rmempty = true;
		o.validate = function(section_id, value) {
			var parts = (value || '').split('/');
			var octets = parts[0].split('.');
			var prefix = Number(parts[1]);
			if (parts.length != 2 || octets.length != 4 || isNaN(prefix) || prefix < 0 || prefix > 32 ||
			    octets.some(function(octet) { return !/^\d{1,3}$/.test(octet) || Number(octet) > 255; }))
				return _('请输入 IPv4 CIDR，例如 192.168.1.0/24');
			return true;
		};

		o = s.option(form.FileUpload, 'source_file', _('导入 IPv4 CIDR 文件'),
			_('可选。文件位于 /etc/npu-policy/lists，每行一个 CIDR；空行、注释和 IPv6 行会忽略，非法 IPv4 会拒绝应用配置。'));
		o.modalonly = true;
		o.root_directory = '/etc/npu-policy/lists';
		o.browser = true;
		o.enable_upload = true;
		o.enable_remove = true;
		o.enable_download = false;
		o.rmempty = true;

		reloadPolicy(m);
		return m.render();
	}
});
