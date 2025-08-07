#!/usr/bin/python3

from netmiko import ConnectHandler
import re
from getpass import getpass

def get_mac_addresses(device):
    connection = ConnectHandler(**device)
    connection.enable()
    output = connection.send_command("show mac-address-table")
    connection.disconnect()
    return output


def parse_mac_table(output):
    mac_count = {f"ethernet 1/0/{i}": 0 for i in range(1, 49)}
    lines = output.splitlines()
    for line in lines:
        if ("Dynamic" in line or "Static" in line) and "CPU" not in line:
            parts = line.split()
            if len(parts) >= 4:
                interface = parts[-1]
                interface = interface.replace("eth", "ethernet ")
                if interface.startswith("ethernet 1/0/"):
                    try:
                        port_number = int(interface.split("/")[-1])
                        if 1 <= port_number <= 48:
                            mac_count[interface] = mac_count.get(interface, 0) + 1
                    except:
                        continue

    return mac_count


def configure_port_security(device, mac_count):
    connection = ConnectHandler(**device)
    connection.enable()
    errdisable_command = [
        f"errdisable recovery cause psecure-violation",
        f"do copy running-config startup-config",
    ]
    for interface, count in mac_count.items():
        if count == 0:
            config_commands = [
                f"interface {interface}",
                f"switchport port-security maximum 0",
                f"switchport port-security violation shutdown",
                f"shutdown",
            ]
        else:
            config_commands = [
                f"interface {interface}",
                f"switchport port-security maximum {count}",
                f"switchport port-security violation shutdown",
            ]
        connection.send_config_set(config_commands)
    connection.send_config_set(errdisable_command)
    connection.disconnect()


def delete_vlan(device, mac_count):
    mac_count_edit = {}
    connection = ConnectHandler(**device)
    connection.enable()
    for interface, count in mac_count.items():
        config_commands = [
            f"do show running-config interface {interface}",
        ]
        vlan_info = connection.send_config_set(config_commands)
        vlan = re.search(r'\bvlan 10\b', vlan_info)
        vlan_n = ["1", "2"]
        if f"switchport hybrid native vlan {vlan_n[0]}" in vlan_info or f"switchport hybrid native vlan {vlan_n[1]}" in vlan_info or vlan:
            mac_count_edit[interface] = count
    connection.disconnect()
    return mac_count_edit


commutator = []

username = input("Input Administrator username: ")
password = getpass("Input Administrator password: ")
for i in range(len(commutator)):
    device = {
        "device_type": "cisco_ios",
        "host": f"{commutator[i]}",
        "username": f"{username}",
        "password": f"{password}",
    }
    try:
        print(commutator[i])
        output = get_mac_addresses(device)
        mac_count = parse_mac_table(output)
        mac_count_edit = delete_vlan(device, mac_count)
        configure_port_security(device, mac_count_edit)
    except Exception as e:
        print(e, commutator[i])


