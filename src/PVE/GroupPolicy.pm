package PVE::GroupPolicy;

use strict;
use warnings;
use JSON;
use Digest::SHA qw(sha256_hex);
use PVE::Tools;
use PVE::Exception qw(raise_param_exc);
use PVE::Cluster;

our $file = '/etc/pve/fygo-group-policy.cfg';

sub ranges {
    my ($str) = @_;
    my @out;
    my @parts;
    for (split(/,/, $str // '', -1)) {
        die "invalid VMID range '$_'\n"
            if !/^\s*([1-9]\d{2,8})(?:\s*-\s*([1-9]\d{2,8}))?\s*$/;
        my ($l, $h) = (0 + $1, 0 + ($2 // $1));
        die "invalid VMID range '$_'\n" if $l > $h;
        push @parts, [$l, $h];
    }
    for my $r (sort { $a->[0] <=> $b->[0] } @parts) {
        if (@out && $out[-1]->[1] + 1 >= $r->[0]) {
            $out[-1]->[1] = $r->[1] if $out[-1]->[1] < $r->[1];
        } else {
            push @out, $r;
        }
    }
    return \@out;
}

sub normalize {
    my ($p) = @_;
    my $rs = ranges($p->{'vmid-range'});
    die "missing VMID range\n" if $p->{enabled} && !@$rs;
    $p->{'vmid-range'} = join(',', map { $_->[0] == $_->[1] ? $_->[0] : join('-', @$_) } @$rs);
    for my $type (qw(pci usb)) {
        my %ids;
        for my $id (split(/,/, $p->{"$type-mappings"} // '')) {
            die "invalid $type mapping ID\n" if $id !~ /^[a-zA-Z][a-zA-Z0-9._-]*$/;
            $ids{$id} = 1;
        }
        $p->{"$type-mappings"} = join(',', sort keys %ids);
    }
    return $p;
}

sub read_config {
    my $raw = -e $file ? PVE::Tools::file_get_contents($file) : undef;
    my $d = defined($raw) ? decode_json($raw) : { version => 1, groups => {} };
    die "invalid group policy version\n"
        if ($d->{version} // 0) != 1 || ref($d->{groups}) ne 'HASH';
    $d->{digest} = sha256_hex($raw // '');
    return $d;
}

sub subject {
    my ($key) = @_;
    return $key =~ /^\@(.+)$/ ? ('groups', $1) : ('users', $key);
}

# Keep user.cfg untouched. The native lock serializes edits with user/group changes.
sub change {
    my ($key, $digest, $p) = @_;
    PVE::AccessControl::lock_user_config(sub {
        my $cfg = PVE::Cluster::cfs_read_file('user.cfg');
        my $data = read_config();
        die "policies changed, reload first\n" if delete($data->{digest}) ne $digest;
        my ($type, $name) = subject($key);
        delete $data->{groups}->{$key};
        die "unknown subject\n" if $p && (!$cfg->{$type}->{$name} || $name eq 'root@pam');
        normalize($p) if $p;
        $data->{groups}->{$key} = $p if $p;
        PVE::Tools::file_set_contents($file, JSON->new->canonical->utf8->encode($data));
    });
}

sub compatible {
    return
        eval { require PVE::QemuServer::GroupPolicy; PVE::QemuServer::GroupPolicy::version() == 1 };
}

sub policies {
    my ($env, $user) = @_;
    $user =~ s/!.*$//;
    return [] if $user eq 'root@pam';
    my $cache = $env->{group_policies} //= {};
    return $cache->{$user} if exists $cache->{$user};
    my $cfg = $env->{user_cfg};
    my $data = $env->{group_file} //= read_config();
    my @out;

    for my $group (sort keys %{ $data->{groups} }) {
        my $p = $data->{groups}->{$group};
        my ($kind, $name) = subject($group);
        next
            unless $p->{enabled}
            && (
                $kind eq 'users'
                ? $user eq $name
                : $cfg->{groups}->{$name}
                && exists($cfg->{groups}->{$name}->{users}->{$user})
            );
        my $blocked = !compatible();
        return $cache->{$user} = [{ blocked => 1 }] if $blocked;
        push @out, { %$p, ranges => ranges($p->{'vmid-range'}) };
    }
    return $cache->{$user} = \@out;
}

sub effective {
    my ($ps, $id) = @_;
    my $out;
    for my $p (@$ps) {
        next if !grep { $id >= $_->[0] && $id <= $_->[1] } @{ $p->{ranges} // [] };
        for my $k (qw(max-memory max-vcpus max-disk-bytes)) {
            next if !$p->{$k};
            $out->{$k} = $p->{$k} if !$out->{$k} || $p->{$k} < $out->{$k};
        }
        for my $type (qw(pci usb)) {
            my $key = "$type-mappings";
            my %ids = map { $_ => 1 } split(/,/, $p->{"allow-$type"} ? $p->{$key} // '' : '');
            if (defined($out->{$key})) {
                %ids = map { $_ => 1 } grep { $ids{$_} } split(/,/, $out->{$key});
            }
            $out->{$key} = join(',', sort keys %ids);
        }
    }
    return $out;
}

# An exact user/group grant is independent of the /vms range. Only
# consider privileges from that leaf, never privileges inherited via a pool.
sub direct {
    my ($env, $user, $id) = @_;
    $user =~ s/!.*$//;
    my $cfg = $env->{user_cfg};
    my (undef, undef, $node) =
        PVE::AccessControl::find_acl_tree_node_parent($cfg->{acl_root}, "vms/$id");
    return {} unless $node;
    my $roles = $node->{users}->{$user};
    if (!$roles) {
        $roles = {};
        for my $group (keys %{ $node->{groups} // {} }) {
            next unless $cfg->{groups}->{$group}->{users}->{$user};
            $roles->{$_} = 1 for keys %{ $node->{groups}->{$group} };
        }
    }
    my %result;
    return {} if exists $roles->{NoAccess};
    for my $role (keys %$roles) {
        $result{$_} = 1 for grep { /^VM\./ } keys %{ $cfg->{roles}->{$role} // {} };
    }
    return \%result;
}

# Ranges constrain inherited grants. An exact ACL outside them has no quota.
sub exception {
    my ($env, $user, $id, $ps) = @_;
    return 0 if $ps->[0]->{blocked};
    my $direct = direct($env, $user, $id);
    my $actual = $env->permissions($user, "/vms/$id");
    return scalar grep { exists $actual->{$_} } keys %$direct;
}

sub can_delegate {
    my ($env, $user, $path) = @_;
    my $ps = policies($env, $user);
    return 1 unless @$ps && $path =~ m!^/vms/(\d+)$!;
    my $id = $1;
    my $vm = PVE::Cluster::get_vmlist()->{ids}->{$id};
    return 1 if $vm && $vm->{type} eq 'lxc';
    return !effective($ps, $id) && exception($env, $user, $id, $ps);
}

sub next_id {
    my ($env, $ids, $requested, $low, $high) = @_;
    my $user = $env->get_user();
    my $ps = policies($env, $user);
    return if !@$ps;
    if (defined($requested)) {
        raise_param_exc({ vmid => "VMID outside allowed ranges" })
            unless effective($ps, $requested) || exception($env, $user, $requested, $ps);
        return;
    }
    # A leaf ACL can replace an inherited VM.Allocate with read-only or NoAccess.
    # Without a general grant, search only sparse leaf grants rather than scanning
    # hundreds of millions of IDs. Allocation via a pool is checked at creation.
    my $pool = grep { $env->check($user, "/pool/$_", ['VM.Allocate'], 1) }
        keys %{ $env->{user_cfg}->{pools} };
    my $general = $pool || $env->permissions($user, '/vms')->{'VM.Allocate'};
    my @ranges = $general ? map { @{ $_->{ranges} // [] } } @$ps : ();
    my $tree = $env->{user_cfg}->{acl_root}->{children}->{vms};
    for my $id (keys %{ $tree->{children} // {} }) {
        next unless $id =~ /^\d+$/ && !exists $ids->{$id};
        push @ranges, [$id, $id]
            if (effective($ps, $id) || exception($env, $user, $id, $ps))
            && $env->check($user, "/vms/$id", ['VM.Allocate'], 1);
    }
    for my $range (sort { $a->[0] <=> $b->[0] } @ranges) {
        my $i = $range->[0] < $low ? $low : $range->[0];
        while ($i < $high && $i <= $range->[1]) {
            return $i if !exists($ids->{$i})
                && ((!$tree->{children}->{$i} && $pool)
                    || $env->check($user, "/vms/$i", ['VM.Allocate'], 1));
            ++$i;
        }
    }
    raise_param_exc({ vmid => "No free VMID in allowed ranges" });
}

# Apply after native ACLs, pools and token privilege separation. Never grant.
sub restrict_vm {
    my ($env, $user, $path, $privs) = @_;
    return unless $path =~ m!^/vms/(\d+)$!;
    my $id = $1;
    my $ps = policies($env, $user);
    return if !@$ps || effective($ps, $id);
    my $ids = ($env->{policy_ids} //= PVE::Cluster::get_vmlist()->{ids});
    return if $ids->{$id} && $ids->{$id}->{type} eq 'lxc';
    my $explicit = $ps->[0]->{blocked} ? {} : direct($env, $user, $id);
    delete $privs->{$_} for grep { /^VM\./ && !$explicit->{$_} } keys %$privs;
}

1;
