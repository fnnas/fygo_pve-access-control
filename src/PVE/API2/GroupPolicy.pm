package PVE::API2::GroupPolicy;

use strict;
use warnings;
use PVE::AccessControl;
use PVE::GroupPolicy;
use PVE::RPCEnvironment;
use PVE::JSONSchema qw(get_standard_option);
use base qw(PVE::RESTHandler);

my $admin = { check => ['perm', '/access', ['Permissions.Modify']] };
my $id = { type => 'string', description => 'User ID or group prefixed by @.' };
my $digest = {
    type => 'string',
    pattern => '^[a-f0-9]{64}$',
    description => 'Policy configuration digest.',
};

__PACKAGE__->register_method({
    name => 'overview',
    path => '',
    method => 'GET',
    permissions => $admin,
    description => 'Read additional VM limits for users and groups.',
    parameters => { additionalProperties => 0, properties => {} },
    returns => { type => 'object', additionalProperties => 1 },
    code => sub {
        my ($param) = @_;
        my $cfg = PVE::RPCEnvironment::get()->{user_cfg};
        my $data = PVE::GroupPolicy::read_config();
        for my $g (keys %{ $data->{groups} }) {
            my $p = $data->{groups}->{$g};
            my ($kind, $name) = PVE::GroupPolicy::subject($g);
            $p->{blocked} = 1
                if $p->{enabled}
                && (!$cfg->{$kind}->{$name}
                    || !PVE::GroupPolicy::compatible());
        }
        return $data;
    },
});

__PACKAGE__->register_method({
    name => 'effective',
    path => 'effective',
    method => 'GET',
    permissions => { user => 'all' },
    description => 'Get the current user VM ranges and effective limits.',
    parameters => {
        additionalProperties => 0,
        properties => { vmid => get_standard_option('pve-vmid', { optional => 1 }) },
    },
    returns => { type => 'object', additionalProperties => 1 },
    code => sub {
        my ($param) = @_;
        my $env = PVE::RPCEnvironment::get();
        my $user = $env->get_user();
        my $ps = $env->vm_group_policies($user);
        return {} unless @$ps;
        my $out = { restricted => 1, ranges => [map { @{ $_->{ranges} // [] } } @$ps] };
        my $limits = $param->{vmid} && PVE::GroupPolicy::effective($ps, $param->{vmid});
        return {}
            if $param->{vmid}
            && !$limits
            && PVE::GroupPolicy::exception($env, $user, $param->{vmid}, $ps);

        if ($limits) {
            for my $k (qw(pci usb)) {
                $limits->{"$k-mappings"} = join(
                    ',',
                    grep {
                        $env->check($user, "/mapping/$k/$_", ['Mapping.Use'], 1)
                    } split(/,/, $limits->{"$k-mappings"}),
                );
            }
            $out->{limits} = $limits;
        }
        return $out;
    },
});

__PACKAGE__->register_method({
    name => 'replace',
    path => '',
    method => 'PUT',
    protected => 1,
    permissions => $admin,
    description => 'Replace a user or group VM policy under the user configuration lock.',
    parameters => {
        additionalProperties => 0,
        properties => {
            subject => $id,
            digest => $digest,
            enabled => {
                type => 'boolean',
                description => 'Apply additional restrictions to QEMU guests.',
            },
            'vmid-range' => {
                type => 'string',
                optional => 1,
                maxLength => 2048,
                description => 'Inclusive VM ID intervals.',
            },
            comment => {
                type => 'string',
                optional => 1,
                maxLength => 512,
                description => 'Description.',
            },
            'max-memory' => {
                type => 'integer',
                minimum => 16,
                optional => 1,
                description => 'Maximum RAM in MiB.',
            },
            'max-vcpus' => {
                type => 'integer',
                minimum => 1,
                optional => 1,
                description => 'Maximum logical processors.',
            },
            'max-disk-bytes' => {
                type => 'integer',
                minimum => 1,
                optional => 1,
                description => 'Total virtual disk space in bytes.',
            },
            (
                map { (
                    "allow-$_" => {
                        type => 'boolean',
                        optional => 1,
                        description => "Allow mapped $_ devices.",
                    },
                    "$_-mappings" => {
                        type => 'string',
                        optional => 1,
                        description => "Allowed $_ mapping IDs.",
                    },
                ) } qw(pci usb)
            ),
        },
    },
    returns => { type => 'null' },
    code => sub {
        my ($p) = @_;
        my $group = delete $p->{subject};
        my $hash = delete $p->{digest};
        PVE::GroupPolicy::change($group, $hash, $p);
        return undef;
    },
});

__PACKAGE__->register_method({
    name => 'remove',
    path => '',
    method => 'DELETE',
    protected => 1,
    permissions => $admin,
    description => 'Remove a VM policy.',
    parameters =>
        { additionalProperties => 0, properties => { subject => $id, digest => $digest } },
    returns => { type => 'null' },
    code => sub {
        my ($p) = @_;
        PVE::GroupPolicy::change($p->{subject}, $p->{digest}, undef);
        return undef;
    },
});
1;
