# Company network standards (example - replace with your own)

## VLAN naming
- VLAN 10 = USERS, VLAN 20 = VOICE, VLAN 30 = SERVERS, VLAN 99 = MGMT
- Never use VLAN 1 for user traffic.

## Hostnames
- Format SITE-ROLE-NN, for example DHK-CORE-01 or DHK-ACC-03

## Mandatory hardening on every device
- service password-encryption
- no ip http server
- ip ssh version 2
- line vty 0 4 -> transport input ssh

## Access port template
interface GigabitEthernet0/1
 description USER-PORT
 switchport mode access
 switchport access vlan 10
 spanning-tree portfast
 spanning-tree bpduguard enable

## OSPF standard
- Process ID 1, backbone area 0, router-id = Loopback0 address
- Use passive-interface default, then enable only on transit links.
