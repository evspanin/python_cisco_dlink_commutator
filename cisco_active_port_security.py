#!/usr/bin/python3

from netmiko import ConnectHandler
from getpass import getpass

def get_mac_addresses(device):
	connection = ConnectHandler(**device)
	connection.enable()
	output = connection.send_command("show mac address-table")
	connection.disconnect()
	return output

def parse_mac_table(output):
	mac_count = {f"fastethernet 0/{i}": 0 for i in range(1,25)}
	lines = output.splitlines()
	for line in lines:
		if ("DYNAMIC" in line or "STATIC" in line) and "CPU" not in line and "Disabled" not in line:
			parts = line.split()
			if len(parts) >= 4:
				interface = parts[-1]
				if interface.startswith("Fa0/"):
					try:
						port_number = int(interface.split("/")[-1])
						interface = interface.replace("Fa", "fastethernet ")
						if 1 <= port_number <= 24:
							mac_count[interface] = mac_count.get(interface, 0) +1
					except:
						continue

	return mac_count

def configure_port_security(device, mac_count):
	connection = ConnectHandler(**device)
	connection.enable()
	errdisable_command = [
		f"errdisable recovery cause psecure-violation",
		f"do write memory",
	]
	for interface, count in mac_count.items():
		if count == 0:
			config_commands = [
                        	f"interface {interface}",
                        	f"switchport port-security maximum 1",
				f"switchport port-security violation shutdown",
				f"switchport port-security",
				f"shutdown",
                	]
		else:
			config_commands = [
				f"interface {interface}",
				f"switchport port-security maximum {count}",
				f"switchport port-security violation shutdown",
				f"switchport port-security",
			]
		connection.send_config_set(config_commands)
	connection.send_config_set(errdisable_command)
	connection.disconnect()

def delete_vlan(device, mac_count):
        mac_count_edit = {}
        connection = ConnectHandler(**device)
        connection.enable()
        vlan = ["1", "2", "3"]
        for interface, count in mac_count.items():
                config_commands = [
                        f"do show running-config interface {interface} | include vlan {vlan[0]}",
                        f"do show running-config interface {interface} | include vlan {vlan[1]}",
                        f"do show running-config interface {interface} | include vlan {vlan[2]}$",
                        ]
                vlan_info = connection.send_config_set(config_commands)
                if f"switchport access vlan {vlan[0]}" in vlan_info or f"switchport access vlan {vlan[1]}" in vlan_info or f"switchport access vlan {vlan[2]}" in vlan_info:
                        mac_count_edit[interface] = count
        connection.disconnect()
        return mac_count_edit

commutator = []


print("Dedicated commands in cisco commutator")
username = input("Input administrator username: ")
password = getpass("Input administrator password: ")
for i in range(len(commutator)):
	device = {
	       "device_type": "cisco_ios",
	       "host": f"{commutator[i]}",
	       "username": f"{username}",
	       "password": f"{password}"
	}
	try:
		print(commutator[i])
		output = get_mac_addresses(device)
		mac_count = parse_mac_table(output)
		mac_count_active = delete_vlan(device,mac_count)
		configure_port_security(device, mac_count_active)
	except Exception as e:
		print(e, commutator[i])
		continue
