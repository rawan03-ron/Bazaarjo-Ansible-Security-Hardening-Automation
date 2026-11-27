# ⚙️ Automated Security Hardening & Compliance Report (`Ansible & CIS Baseline`)

**Security Automation Engineer:** Rawan Semrin  
**Program:** NCSC — Masar Cybersecurity Training (Security Automation & Configuration Management)  
**Target Infrastructure:** Bazaarjo Build Server (`Ubuntu 22.04` Container)  
**Standards Applied:** `CIS Ubuntu Linux 22.04 Benchmark` | `Infrastructure as Code (IaC)`  
**Classification:** `TLP:WHITE` — Educational & DevSecOps Portfolio Case Study  

---

## 1. Executive Summary

This report documents the end-to-end automated security hardening of the **Bazaarjo Build Server**. Following a comprehensive pre-state configuration audit that uncovered critical privilege escalation vectors (`SUID` binaries, blanket `sudo NOPASSWD`), insecure temporary directory permissions, and missing job-scheduling controls, an idempotent **CIS-Compliant Ansible Playbook** was engineered and executed to enforce a hardened production baseline.

---

## 2. Pre-State Security Audit Findings (`Before Remediation`)

Prior to automation, the build server exhibited multiple high-severity misconfigurations:
* **World-Writable Temporary Directories (`Missing Sticky Bit`):** `/tmp` and `/var/tmp` were configured as `drwxrwxrwx` (`0777`), allowing any local user to rename or delete files owned by other users.
* **Permissive Default `UMASK`:** `/etc/login.defs` used `UMASK 0022`, granting world-read permissions on newly created user files by default.
* **Unrestricted Job Scheduling (`Cron/At`):** Absence of `/etc/cron.allow` and `/etc/at.allow` allowed unprivileged accounts to schedule arbitrary background jobs.
* **Privilege Escalation (`SUID` & `Sudo NOPASSWD`):** Custom binary `/usr/local/bin/hello` carried both the `SUID` bit and world-writable permissions (`-rwsrwxrwx`), while `/etc/sudoers.d/090-bazaarjo-weak` granted `%developers ALL=(ALL) NOPASSWD:ALL`.

<p align="center">
  <img src="images/01-pre-state-tmp-umask.png" alt="Pre-State Audit of /tmp Permissions and UMASK" width="850" />
</p>
<p align="center">
  <img src="images/02-pre-state-sudo-suid.png" alt="Pre-State Audit of Sudoers NOPASSWD and SUID Binary" width="850" />
</p>
---

## 3. Automated Enforcement & Post-State Verification

### 3.1 Ansible Playbook Execution & Idempotency Proof
Executed `ansible-playbook hardening_final.yml` locally on the build server (`PLAY RECAP: ok=7, failed=0, unreachable=0`), confirming clean enforcement across all seven CIS control domains and idempotent behavior on subsequent runs.

<p align="center">
  <img src="images/03-ansible-playbook-execution.png" alt="Ansible Playbook Execution and Play Recap" width="850" />
</p>

### 3.2 Patch & Configuration Verification Matrix

| Control Area | CIS Control | Verification Command | Post-State Hardened Result | Status |
| :--- | :--- | :--- | :--- | :---: |
| **Temporary Directories** | `CIS 1.1.2` / `1.1.3` | `ls -ld /tmp /var/tmp` | `drwxrwxrwt` (`1777` Sticky Bit enforced) | **PASS** |
| **System `UMASK`** | `CIS 5.4.4` | `grep "UMASK" /etc/login.defs` | `UMASK 027` | **PASS** |
| **Password Aging Policy** | `CIS 5.4.1.1`–`5.4.1.3` | `grep "PASS_MAX_DAYS" /etc/login.defs` | `MAX: 90` \| `MIN: 7` \| `WARN: 14` | **PASS** |
| **Cron / At Access Control** | `CIS 5.1.8` / `5.1.9` | `ls -l /etc/cron.allow /etc/at.allow` | Mode `0600` (`allow`-only; `.deny` removed) | **PASS** |
| **Legal Login Banners** | `CIS 1.7.1` / `1.7.2` | `cat /etc/issue.net` | Authorized-access legal warning populated | **PASS** |
| **PATH Hygiene** | `CIS 6.2.6` | `echo $PATH` | Clean system paths; zero relative `.` entries | **PASS** |
| **SUID & Sudo Hygiene** | `CIS 5.3.4` / `6.1.10` | `ls -l /usr/local/bin/hello` | `-rwxr-xr-x` (`0755`); weak `sudoers` removed | **PASS** |

<p align="center">
  <img src="images/04-post-state-tmp-umask.png" alt="Post-State Verification of Sticky Bit and UMASK 027" width="850" />
</p>
<p align="center">
  <img src="images/05-post-state-suid-sudo-removed.png" alt="Post-State Verification of SUID Removal and Sudo Cleanup" width="850" />
</p>

---

## 4. Production Ansible Playbook (`hardening_final.yml`)

```yaml
---
- name: "Final CIS-Compliant Hardening - Rawan Semrin"
  hosts: localhost
  connection: local
  become: yes
  tasks:
    - name: "Hardening 1: Secure Temporary Directories (Sticky Bit)"
      ansible.builtin.file:
        path: "{{ item }}"
        mode: '1777'
      loop:
        - /tmp
        - /var/tmp

    - name: "Hardening 2: Enforce Secure UMASK & Password Aging"
      ansible.builtin.lineinfile:
        path: /etc/login.defs
        regexp: "{{ item.reg }}"
        line: "{{ item.line }}"
      loop:
        - { reg: '^UMASK', line: 'UMASK           027' }
        - { reg: '^PASS_MAX_DAYS', line: 'PASS_MAX_DAYS   90' }
        - { reg: '^PASS_MIN_DAYS', line: 'PASS_MIN_DAYS   7' }
        - { reg: '^PASS_WARN_AGE', line: 'PASS_WARN_AGE   14' }

    - name: "Hardening 3: Secure cron/at Access Controls (Allow-Only)"
      block:
        - ansible.builtin.file:
            path: "/etc/{{ item }}.allow"
            state: touch
            mode: '0600'
          loop: [cron, at]
        - ansible.builtin.file:
            path: "/etc/{{ item }}.deny"
            state: absent
          loop: [cron, at]

    - name: "Hardening 4: Set Legal Login Banners"
      ansible.builtin.copy:
        dest: /etc/issue.net
        mode: '0644'
        content: |
          ********************************************
          *         AUTHORIZED ACCESS ONLY           *
          *  ALL ACTIVITIES ARE LOGGED & MONITORED   *
          ********************************************

    - name: "Hardening 5: Secure PATH Variable"
      ansible.builtin.lineinfile:
        path: /etc/environment
        regexp: '^PATH=.*'
        line: 'PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"'

    - name: "Hardening 6: Remove Sudo NOPASSWD and SUID Flags"
      block:
        - ansible.builtin.file:
            path: /etc/sudoers.d/090-bazaarjo-wrong
            state: absent
        - ansible.builtin.file:
            path: /usr/local/bin/hello
            mode: '0755'

    - name: "Hardening 7: Fix World-Writable Files"
      ansible.builtin.shell: "find /usr/local /opt -type f -perm -002 -exec chmod 755 {} \\;"
      changed_when: false
```

---

## 5. Continuous Compliance Roadmap & Recommendations

1. **Automated Drift Auditing (`Lynis`):** Schedule weekly automated `Lynis` security audits via systemd timers to detect configuration drift and generate compliance scorecards.
2. **GitOps & CI/CD Integration:** Store `hardening_final.yml` in a protected Git repository and execute it automatically during container/VM golden-image builds.
3. **Centralized Integrity & Sudo Monitoring:** Forward `/var/log/auth.log` and `auditd` file-integrity events on `/etc/sudoers.d/` and `/usr/local/bin/` to a central SIEM (Wazuh/ELK) for real-time alerting.
