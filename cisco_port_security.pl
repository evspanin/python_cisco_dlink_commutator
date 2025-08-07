#!/usr/bin/env perl
$SNMPTrapperFile = '/tmp/cisco_port_security.tmp';
$DateTimeFormat = '%d-%m-%Y %T';
$ZabbixUser = '';
$ZabbixPassword = '';
$ZabbixServer = '';
$ZabbixKey = 'trap.receiver';

use Fcntl qw(O_WRONLY O_APPEND O_CREAT);
use POSIX qw(strftime);
use NetSNMP::TrapReceiver;
use File::Temp qw/ tempfile /;
use DBI;
use Fcntl qw(:flock);

my $state_file = '/tmp/portsec_traps.dat';
my $cooldown_time = 300;

sub check_and_update_state
{
	my ($switch_ip, $interface) = @_;
	my $trap_key = "$switch_ip:$interface";
	my $now = time();
	my $should_send = 1;

    # Блокируем файл для безопасной работы
	open(my $lock_fh, '>>', $state_file) or return 1;
	flock($lock_fh, LOCK_EX) or return 1;

    # Читаем текущее состояние
	my %state;
	if (-e $state_file)
	{
		open(my $fh, '<', $state_file) or return 1;
		while (<$fh>)
		{
			chomp;
			my ($time, $key) = split /\|/;
			$state{$key} = $time;
		}
		close $fh;
	}

    # Проверяем нужно ли отправлять
	if (exists $state{$trap_key} && ($now - $state{$trap_key}) < $cooldown_time)
	{
		$should_send = 0;
	} 
	else 
	{
        	$state{$trap_key} = $now;
	}

    # Обновляем файл состояния
	open(my $fh, '>', $state_file) or return 1;
	for my $key (keys %state)
	{
		print $fh "$state{$key}|$key\n";
	}
	close $fh;
	close $lock_fh;

	return $should_send;
}

sub get_header_regex
{
	my $format = shift;
	my $regex = $format;

	$regex =~ s/%Y/[0-9]{4}/g;
	$regex =~ s/%m/[0-9]{2}/g;
	$regex =~ s/%d/[0-9]{2}/g;
	$regex =~ s/%T/[0-9]{2}:[0-9]{2}:[0-9]{2}/g;
	$regex =~ s/%z/[+-][0-9]{4}/g;
	$regex =~ s/%H/[0-9]{2}/g;
	$regex =~ s/%M/[0-9]{2}/g;
	$regex =~ s/%S/[0-9]{2}/g;

	return "$regex ZBXTRAP";
}

sub zabbix_receiver
{
	my (%pdu_info) = %{$_[0]};
	my (@varbinds) = @{$_[1]};
	my $r = get_header_regex $DateTimeFormat;
	
	my %communigate = (
		'CISCO 2960' => 'STRING: "PORT_SECURITY"',
	);
	
	my @temp_data;
	foreach my $varbind (@varbinds)
        {
      		my $oid = $varbind->[0];
		my $value = $varbind->[1];
		my $type = $varbind->[2];
		push @temp_data, { oid => $oid, value => $value, type => $type };
	}

	# fail if received vars clearly contain injection
	foreach my $x (@varbinds)
	{
		if ($x->[1] =~ /$r/)
		{
			return NETSNMPTRAPD_HANDLER_FAIL;
		}
	}

	# open the output file
        unless (sysopen(OUTPUT_FILE, $SNMPTrapperFile, O_WRONLY|O_APPEND|O_CREAT, 0666))
        {
                print STDERR "Cannot open [$SNMPTrapperFile]: $!\n";
                return NETSNMPTRAPD_HANDLER_FAIL;
        }

	# get the host name
	my $hostname = $pdu_info{'receivedfrom'} || 'unknown';
	if ($hostname ne 'unknown')
	{
		$hostname =~ /\[(.*?)\].*/;                    # format: "UDP: [127.0.0.1]:41070->[127.0.0.1]"
		$hostname = $1 || 'unknown';
	}
	
	my $dsn  = "DBI:mysql:database=zabbix;host=localhost";
	my $dbh = DBI->connect($dsn, $ZabbixUser, $ZabbixPassword, {
		RaiseError=>1,
		AutoCommit=>1
	}) or die "Не удалось подключиться к базе данных: $DBI::errstr";

	my $sth = $dbh->prepare("select hostid from interface where ip=?");
	$sth->execute($hostname);
	while (my @row = $sth->fetchrow_array)
	{
	        my $hostid = $row[0];
        	my $sth1 = $dbh->prepare("select host from hosts where hostid=?");
	        $sth1->execute($hostid);
	        while (my @row1 = $sth1->fetchrow_array)
	        {
		        my $name = $row1[0];
		        push @result_name, $name;
	        }
	}
	$sth->finish;
	$dbh->disconnect;

	my $result = 0;
	foreach my $entry (@temp_data)
        {
		my $oid = $entry->{oid};
		my $type = $entry->{type};
		my $value = $entry->{value};
		my $check = grep { $_ eq $value } values %communigate;
		if ($check)
		{
			$result = 1;
			last;
		}
                else
                {
                	next;
		}
        }

	# print the variable bindings:
	my @trap_data;
	my $interface;
	if ($result)
	{
		foreach my $x (@varbinds)
		{
			$temp_value = $x->[1];
			if ($temp_value !~ /STRING: "Security/)
			{
				next;
			}
			else
			{
				push @trap_data, "$x->[1]";
                		if ($temp_value =~ /port\s+([A-Za-z]+\d+\/\d+)/)
                		{
                        		$interface = $1;
                		}
			}
		}
		if ($interface)
		{
			unless (check_and_update_state($hostname, $interface)) 
			{
                		close OUTPUT_FILE;
                		return NETSNMPTRAPD_HANDLER_OK;
			}
        		my $result_data = join("\n", @trap_data);
			$result_data =~ s/^STRING: //;
	        	$result_data =~ s/"/\\"/g;
        		$result_data =~ s/`/\\`/g;
	        	$result_data =~ s/\$/\\\$/g;
			printf OUTPUT_FILE "zabbix_sender -z $ZabbixServer -s @result_name -k $ZabbixKey -o \"$result_data\"\n";
        		system("zabbix_sender -z $ZabbixServer -s @result_name -k $ZabbixKey -o \"$result_data\"");
		}
	}
	@result_name = ();
	@trap_data = ();
	close OUTPUT_FILE;
	return NETSNMPTRAPD_HANDLER_OK;
}

NetSNMP::TrapReceiver::register("all", \&zabbix_receiver) or
	die "failed to register Zabbix SNMP trap receiver\n";

print STDOUT "Loaded Zabbix SNMP trap receiver\n";
