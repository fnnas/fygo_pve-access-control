#!/usr/bin/perl
use strict;
use warnings;
use Test::More;
use PVE::AccessControl;
use PVE::RPCEnvironment;
use PVE::GroupPolicy;

is_deeply(
    PVE::GroupPolicy::ranges('900, 150-199,100-149,175-210'),
    [[100, 210], [900, 900]],
    'merge sorted union',
);
for my $bad ('99', '200-100', '100,,199', '1000000000', '-1', '1e4', '100-') {
    ok(!eval { PVE::GroupPolicy::ranges($bad); 1 }, "reject $bad");
}
my $env = PVE::RPCEnvironment->init('cli');
my $user = 'joe@pve';
$env->init_request(userconfig => 'test1.cfg');
$env->set_user($user);
my $cfg = $env->{user_cfg};
my $root = $cfg->{acl_root};

sub grant {
    my ($path, $kind, $key, $role) = @_;
    my $node = PVE::AccessControl::find_acl_tree_node($root, $path);
    $node->{$kind}->{$key} = { $role => 1 };
}
grant('/vms', 'groups', 'testgroup1', 'PVEVMAdmin');
grant('/vms/999', 'users', $user, 'PVEVMAdmin');
grant('/vms/998', 'groups', 'testgroup1', 'PVEAuditor');
grant('/vms/997', 'users', $user, 'NoAccess');
grant('/vms/110', 'users', $user, 'NoAccess');
$env->{policy_ids} = { 996 => { type => 'lxc' } };
$env->{group_file} = {
    groups => {
        '@testgroup1' => {
            enabled => 1,
            'vmid-range' => '100-199',
            'max-memory' => 2048,
            'allow-pci' => 1,
            'pci-mappings' => 'gpu,a',
        },
        $user => {
            enabled => 1,
            'vmid-range' => '150-230',
            'max-memory' => 1024,
            'allow-pci' => 1,
            'pci-mappings' => 'b,gpu',
        },
        'alex@pve' => { enabled => 1, 'vmid-range' => '100-199' },
    },
};
{
    no warnings 'redefine';
    local *PVE::GroupPolicy::compatible = sub { 1 };
    my $ps = $env->vm_group_policies($user);
    is(PVE::GroupPolicy::next_id($env, {}, undef, 110, 120), 111, 'skip NoAccess on a free ID');
    is(scalar @$ps, 2, 'combine personal and group rules');
    is(PVE::GroupPolicy::effective($ps, 100)->{'max-memory'}, 2048, 'single rule');
    is(PVE::GroupPolicy::effective($ps, 150)->{'max-memory'}, 1024, 'strict memory');
    is(PVE::GroupPolicy::effective($ps, 199)->{'pci-mappings'}, 'gpu', 'mapping intersection');
    is(PVE::GroupPolicy::effective($ps, 230)->{'pci-mappings'}, 'b,gpu', 'single personal rule');
    is(PVE::GroupPolicy::effective($ps, 999), undef, 'leaf exemption has no quota');

    for my $id (100, 149, 150, 199, 230, 996, 999) {
        ok($env->check($user, "/vms/$id", ['VM.Allocate'], 1), "native access $id");
    }
    for my $id (110, 231, 997, 998) {
        ok(!$env->check($user, "/vms/$id", ['VM.Allocate'], 1), "no administration $id");
    }
    ok($env->check($user, '/vms/998', ['VM.Audit'], 1), 'direct group audit');
    ok(!PVE::GroupPolicy::exception($env, $user, 997, $ps), 'NoAccess cannot exempt');
    ok(PVE::GroupPolicy::exception($env, $user, 999, $ps), 'direct user grant');
    ok(!$env->check('alex@pve', '/vms/100', ['VM.Allocate'], 1), 'no implicit VM grant');
    is_deeply($env->vm_group_policies('root@pam'), [], 'root exempt');
    is_deeply($env->vm_group_policies($user . '!client'), $ps, 'tokens follow the owner');
    is(PVE::GroupPolicy::next_id($env, { 100 => {} }, undef, 100, 1000), 101, 'first free ID');
    ok(!eval { PVE::GroupPolicy::next_id($env, {}, 231, 100, 1000); 1 }, 'outside range rejected');
    ok(eval { PVE::GroupPolicy::next_id($env, {}, 999, 100, 1000); 1 }, 'explicit outside ID');
    is(PVE::GroupPolicy::next_id($env, {}, undef, 500, 1000), 999, 'skip gap and audit-only VM');
}
done_testing();
