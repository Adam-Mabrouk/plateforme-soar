#!/bin/bash
# VM victime : agent Wazuh et compte faible du scénario 1.
set -euxo pipefail
export DEBIAN_FRONTEND=noninteractive
curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --dearmor --yes -o /usr/share/keyrings/wazuh.gpg
echo 'deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main' > /etc/apt/sources.list.d/wazuh.list
apt-get update
# Même version que le manager, puis gelée.
WAZUH_MANAGER=__IP_SERVEUR__ WAZUH_AGENT_NAME=victime apt-get install -y wazuh-agent=4.14.12-1
apt-mark hold wazuh-agent

cat > /var/ossec/etc/ossec.conf <<'CONF'
<ossec_config>
  <client>
    <server>
      <address>__IP_SERVEUR__</address>
      <port>1514</port>
      <protocol>tcp</protocol>
    </server>
    <notify_time>10</notify_time>
    <time-reconnect>20</time-reconnect>
    <auto_restart>yes</auto_restart>
    <crypto_method>aes</crypto_method>
    <enrollment>
      <enabled>yes</enabled>
      <manager_address>__IP_SERVEUR__</manager_address>
      <agent_name>victime</agent_name>
    </enrollment>
  </client>

  <!-- Connexions SSH, sudo et créations de comptes : scénarios 1 et 3 -->
  <localfile>
    <log_format>syslog</log_format>
    <location>/var/log/auth.log</location>
  </localfile>

  <!-- Appels système surveillés par auditd : scénario 3 -->
  <localfile>
    <log_format>audit</log_format>
    <location>/var/log/audit/audit.log</location>
  </localfile>

  <!-- Trace des réponses exécutées par l'agent -->
  <localfile>
    <log_format>syslog</log_format>
    <location>/var/ossec/logs/active-responses.log</location>
  </localfile>

  <!-- Intégrité des fichiers, en temps réel : scénario 2 -->
  <syscheck>
    <disabled>no</disabled>
    <frequency>3600</frequency>
    <scan_on_start>yes</scan_on_start>
    <directories realtime="yes" check_all="yes">/etc/cron.d,/srv/depot</directories>
  </syscheck>

  <rootcheck><disabled>yes</disabled></rootcheck>
  <sca><enabled>no</enabled></sca>
  <active-response><disabled>no</disabled></active-response>
</ossec_config>
CONF
chown root:wazuh /var/ossec/etc/ossec.conf
chmod 640 /var/ossec/etc/ossec.conf
mkdir -p /srv/depot
# Ubuntu regroupe les lignes identiques (« message repeated 5 times ») : Wazuh compterait trop peu d'échecs SSH.
sed -i 's/^\$RepeatedMsgReduction on/$RepeatedMsgReduction off/' /etc/rsyslog.conf
systemctl restart rsyslog

# Compte volontairement faible. Il n'existe que dans ce laboratoire isolé.
id stagiaire 2>/dev/null || useradd -m -s /bin/bash stagiaire
echo 'stagiaire:azerty123' | chpasswd
printf 'Match User stagiaire\n    PasswordAuthentication yes\n' > /etc/ssh/sshd_config.d/99-labo.conf
sshd -t
systemctl restart ssh
systemctl disable --now unattended-upgrades apt-daily.timer apt-daily-upgrade.timer || true
systemctl enable --now auditd rsyslog cron wazuh-agent
