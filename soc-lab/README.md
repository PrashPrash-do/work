# SOC Home Lab with Wazuh

Detect an SSH brute-force attempt in your own lab, then write it up. **These files have not been run against a live Wazuh server yet.**

## You need
An Ubuntu 24.04 VM with 4 CPUs, 8 GB RAM and 50 GB disk (Wazuh's guide for 1-25 agents). On a 16 GB laptop, close other apps and keep the VM on the drive with the most space.

## Steps
1. Install Wazuh (from the official quickstart, https://documentation.wazuh.com/current/quickstart.html):

       curl -sO https://packages.wazuh.com/4.14/wazuh-install.sh && sudo bash ./wazuh-install.sh -a

2. Save the dashboard password it prints. Do not commit it.
3. Install the SSH server: `sudo apt install openssh-server`
4. Add `local_rules.xml` to `/var/ossec/etc/rules/local_rules.xml`, then `sudo systemctl restart wazuh-manager`.
5. Run `./simulate.sh <vm-ip>`. These are made-up user names, so expect rule 5710.
6. To test rules 100100 and 100101, create a throwaway user on the VM, type a wrong password eight times, then log in correctly. Delete the user afterwards.
7. Fill in `incident-report.md` with screenshots.

Keep the VM on a host-only network. Never point the script at a machine you do not own.
