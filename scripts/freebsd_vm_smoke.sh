#!/bin/sh
# Real-install FreeBSD verification harness executed inside a FreeBSD 14+ VM
# (GitHub Actions vmactions/freebsd-vm). Uses cross-compiled FreeBSD binaries
# placed in ./.freebsd-ci/ by the CI workflow.
set -eu

BIN_DIR="./.freebsd-ci"
CORE_BIN="${BIN_DIR}/crolendar-core"
MAIN_BIN="${BIN_DIR}/crolendar"
INBOX_BIN="${BIN_DIR}/crolendar-inbox"
CORE_TEST="${BIN_DIR}/core.test"
SSHINIT_TEST="${BIN_DIR}/sshinit.test"

uname -a
freebsd-version || true

# 1. Basic binary execution and version checks on real FreeBSD.
"${MAIN_BIN}" --version
"${CORE_BIN}" --version
"${INBOX_BIN}" --version

# 2. Run native FreeBSD Go unit tests from their package directories.
(cd internal/core && ../../.freebsd-ci/core.test -test.v -test.run 'TestFreeBSD_|TestParseCron|TestPhase5_3A_At')
(cd internal/sshinit && ../../.freebsd-ci/sshinit.test -test.v -test.run 'TestFormatCoreInstallInfo')

# 3. Stock FreeBSD install dump via crolendar-core --dump.
TMP_WORK="$(mktemp -d)"
trap 'rm -rf "${TMP_WORK}"' EXIT

STOCK_DUMP="${TMP_WORK}/stock.json"
XDG_CONFIG_HOME="${TMP_WORK}/xdg" "${CORE_BIN}" --dump > "${STOCK_DUMP}"

# Verify zero-write invariant on real FreeBSD.
if [ -d "${TMP_WORK}/xdg" ] && [ -n "$(ls -A "${TMP_WORK}/xdg" 2>/dev/null || true)" ]; then
  echo "FAIL: crolendar-core wrote to XDG_CONFIG_HOME on FreeBSD" >&2
  exit 1
fi

# Verify stock /etc/crontab + /etc/periodic + clean unavailability of systemd/anacron/launchd.
grep -q '"source":"cron"' "${STOCK_DUMP}"
grep -q 'save-entropy' "${STOCK_DUMP}"
grep -q 'newsyslog' "${STOCK_DUMP}"
grep -q '"source":"periodic"' "${STOCK_DUMP}"
grep -q 'periodic/daily/400.status-disks' "${STOCK_DUMP}"
grep -q 'periodic/daily/100.clean-disks' "${STOCK_DUMP}"
grep -q 'periodic/security/100.chksetuid' "${STOCK_DUMP}"
# Disabled 100.clean-disks must carry (disabled) and never be armed.
grep -Eq '"title":"periodic/daily/100\.clean-disks"[^}]*"schedule_label":"periodic · daily \(disabled\)"' "${STOCK_DUMP}"
# Conditional 221.backup-gpart must state enable state unknown.
grep -Eq '"title":"periodic/daily/221\.backup-gpart"[^}]*enable state unknown' "${STOCK_DUMP}"
# Linux/macOS-only schedulers must report unavailable cleanly (no error).
grep -Eq '"name":"systemd"[^}]*"unavailable":true' "${STOCK_DUMP}"
grep -Eq '"name":"anacron"[^}]*"unavailable":true' "${STOCK_DUMP}"
if grep -q '"name":"launchd"' "${STOCK_DUMP}"; then
  echo "FAIL: launchd must not auto-enable on FreeBSD" >&2
  exit 1
fi

# 4. Live mutation checks: disable a stock periodic script via /etc/periodic.conf,
# then edit/remove periodic daily in /etc/crontab and verify schedule honesty.
cp /etc/crontab "${TMP_WORK}/crontab.orig"
if [ -f /etc/periodic.conf ]; then
  cp /etc/periodic.conf "${TMP_WORK}/periodic.conf.orig"
fi
restore_etc() {
  cp "${TMP_WORK}/crontab.orig" /etc/crontab || true
  if [ -f "${TMP_WORK}/periodic.conf.orig" ]; then
    cp "${TMP_WORK}/periodic.conf.orig" /etc/periodic.conf || true
  else
    rm -f /etc/periodic.conf || true
  fi
  rm -rf "${TMP_WORK}"
}
trap restore_etc EXIT

printf '\ndaily_status_disks_enable="NO"\n' >> /etc/periodic.conf
DISABLED_DUMP="${TMP_WORK}/disabled.json"
XDG_CONFIG_HOME="${TMP_WORK}/xdg" "${CORE_BIN}" --dump > "${DISABLED_DUMP}"
grep -Eq '"title":"periodic/daily/400\.status-disks"[^}]*"schedule_label":"periodic · daily \(disabled\)"' "${DISABLED_DUMP}"

# Restore periodic.conf, then edit periodic daily schedule in /etc/crontab.
if [ -f "${TMP_WORK}/periodic.conf.orig" ]; then
  cp "${TMP_WORK}/periodic.conf.orig" /etc/periodic.conf
else
  rm -f /etc/periodic.conf
fi
sed 's/1[[:space:]]*3[[:space:]]*\*[[:space:]]*\*[[:space:]]*\*[[:space:]]*root[[:space:]]*periodic daily/42 2 * * * root periodic daily/' "${TMP_WORK}/crontab.orig" > /etc/crontab
EDITED_DUMP="${TMP_WORK}/edited.json"
XDG_CONFIG_HOME="${TMP_WORK}/xdg" "${CORE_BIN}" --dump > "${EDITED_DUMP}"
grep -Eq '"title":"periodic/daily/400\.status-disks"[^}]*"raw_schedule":"42 2 \* \* \*"' "${EDITED_DUMP}"

# Remove periodic daily line from /etc/crontab -> must report (not scheduled), never hardcoded.
grep -v 'periodic daily' "${TMP_WORK}/crontab.orig" > /etc/crontab
REMOVED_DUMP="${TMP_WORK}/removed.json"
XDG_CONFIG_HOME="${TMP_WORK}/xdg" "${CORE_BIN}" --dump > "${REMOVED_DUMP}"
grep -Eq '"title":"periodic/daily/400\.status-disks"[^}]*"schedule_label":"periodic · daily \(not scheduled\)"' "${REMOVED_DUMP}"
cp "${TMP_WORK}/crontab.orig" /etc/crontab

# 5. Live user crontab with FreeBSD extensions (@every_minute, @every_second, @300, -n, -q, @reboot).
printf '%s\n' \
  '@every_minute -q /usr/bin/true' \
  '@every_second -n /usr/bin/true' \
  '@300 -n -q /usr/bin/true' \
  '@reboot /usr/bin/true' | crontab -
EXT_DUMP="${TMP_WORK}/ext.json"
XDG_CONFIG_HOME="${TMP_WORK}/xdg" "${CORE_BIN}" --dump > "${EXT_DUMP}"
grep -q '"raw_schedule":"@every_minute"' "${EXT_DUMP}"
grep -q '"raw_schedule":"@every_second"' "${EXT_DUMP}"
grep -Eq '"raw_schedule":"@300"[^}]*"schedule_label":"@300 \(after completion\)"' "${EXT_DUMP}"
grep -q '"raw_schedule":"@reboot"' "${EXT_DUMP}"
crontab -r || true

# 6. Live FreeBSD at(1) / atq(1) parsing check.
if command -v at >/dev/null 2>&1 && command -v atq >/dev/null 2>&1; then
  echo "/usr/bin/true" | at now + 2 hours 2>/dev/null || true
  if [ -n "$(atq 2>/dev/null || true)" ]; then
    AT_DUMP="${TMP_WORK}/at.json"
    XDG_CONFIG_HOME="${TMP_WORK}/xdg" "${CORE_BIN}" --dump > "${AT_DUMP}"
    grep -q '"source":"at"' "${AT_DUMP}"
    for jid in $(atq | awk 'NR>1 {print $NF}'); do
      atrm "${jid}" 2>/dev/null || true
    done
  fi
fi

# 7. Real SSH crolendar-core --dump path on FreeBSD subject (loopback sshd).
install -m 0755 "${CORE_BIN}" /usr/local/bin/crolendar-core
SSH_DIR="${TMP_WORK}/ssh"
mkdir -p "${SSH_DIR}"
chmod 0700 "${SSH_DIR}"
ssh-keygen -q -t ed25519 -N "" -f "${SSH_DIR}/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -f "${SSH_DIR}/client_ed25519"
cp "${SSH_DIR}/client_ed25519.pub" "${SSH_DIR}/authorized_keys"
chmod 0600 "${SSH_DIR}/authorized_keys"
printf '[127.0.0.1]:22222 %s\n' "$(cat "${SSH_DIR}/host_ed25519.pub")" > "${SSH_DIR}/known_hosts"
chmod 0600 "${SSH_DIR}/known_hosts"
cat > "${SSH_DIR}/sshd_config" <<EOF
Port 22222
ListenAddress 127.0.0.1
HostKey ${SSH_DIR}/host_ed25519
AuthorizedKeysFile ${SSH_DIR}/authorized_keys
PubkeyAuthentication yes
StrictModes no
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
PermitRootLogin prohibit-password
PidFile ${SSH_DIR}/sshd.pid
Subsystem sftp /usr/libexec/sftp-server
EOF
/usr/sbin/sshd -D -e -f "${SSH_DIR}/sshd_config" >"${SSH_DIR}/sshd.log" 2>&1 &
SSHD_PID=$!
ROOT_SSH_CFG="/root/.ssh/config"
if [ -f "${ROOT_SSH_CFG}" ]; then
  cp "${ROOT_SSH_CFG}" "${TMP_WORK}/root_ssh_config.orig"
fi
cleanup_all() {
  kill "${SSHD_PID}" 2>/dev/null || true
  if [ -f "${TMP_WORK}/root_ssh_config.orig" ]; then
    cp "${TMP_WORK}/root_ssh_config.orig" "${ROOT_SSH_CFG}" || true
  else
    rm -f "${ROOT_SSH_CFG}" || true
  fi
  restore_etc
}
trap cleanup_all EXIT

# Wait briefly for loopback sshd to bind 127.0.0.1:22222.
i=0
while [ "${i}" -lt 25 ]; do
  if nc -z 127.0.0.1 22222 2>/dev/null; then
    break
  fi
  i=$((i + 1))
  sleep 0.2
done

cat > "${SSH_DIR}/ssh_config" <<EOF
Host fbsd-loopback
  HostName 127.0.0.1
  Port 22222
  User $(id -un)
  IdentityFile ${SSH_DIR}/client_ed25519
  IdentitiesOnly yes
  UserKnownHostsFile ${SSH_DIR}/known_hosts
  StrictHostKeyChecking yes
EOF

SSH_DUMP="${TMP_WORK}/ssh_dump.json"
if ! ssh -F "${SSH_DIR}/ssh_config" -o BatchMode=yes -T -n fbsd-loopback crolendar-core --dump > "${SSH_DUMP}"; then
  echo "=== loopback sshd.log ===" >&2
  cat "${SSH_DIR}/sshd.log" >&2 || true
  exit 1
fi
grep -q '"source":"cron"' "${SSH_DUMP}"
grep -q '"source":"periodic"' "${SSH_DUMP}"

# OpenSSH resolves ~/.ssh/config from passwd pw_dir (/root), not $HOME.
mkdir -p /root/.ssh
chmod 0700 /root/.ssh
cp "${SSH_DIR}/ssh_config" "${ROOT_SSH_CFG}"
chmod 0600 "${ROOT_SSH_CFG}"

# Also verify workstation `crolendar` consumes the live FreeBSD SSH subject via SSHProvider!
HOME_WRAP="${TMP_WORK}/home"
mkdir -p "${HOME_WRAP}/.config/crolendar"
chmod 0700 "${HOME_WRAP}/.config/crolendar"
cat > "${HOME_WRAP}/.config/crolendar/config.json" <<EOF
{
  "version": 2,
  "hosts": [
    {"target": "fbsd-loopback", "label": "FreeBSD VM"}
  ]
}
EOF
chmod 0600 "${HOME_WRAP}/.config/crolendar/config.json"
EVENTS_JSON="${TMP_WORK}/events.json"
HOME="${HOME_WRAP}" XDG_CONFIG_HOME="${HOME_WRAP}/.config" "${MAIN_BIN}" events --json --since 24h > "${EVENTS_JSON}"
if grep -Eq '"status":[[:space:]]*"error"' "${EVENTS_JSON}"; then
  echo "FAIL: unexpected source_health error on FreeBSD loopback:" >&2
  cat "${EVENTS_JSON}" >&2
  exit 1
fi
grep -q 'Source ssh:fbsd-loopback has unavailable scheduler(s): systemd, anacron' "${EVENTS_JSON}"

# Verify workstation `crolendar mcp` decodes live FreeBSD SSH subject jobs (cron + periodic)
# with Branch A remote governance applied end-to-end.
MCP_OUT="${TMP_WORK}/mcp_out.jsonl"
(printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"freebsd-smoke","version":"1.0"}}}' \
  '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_jobs","arguments":{"source":"ssh:fbsd-loopback"}}}' ; sleep 3) \
  | HOME="${HOME_WRAP}" XDG_CONFIG_HOME="${HOME_WRAP}/.config" "${MAIN_BIN}" mcp --anacron off --at off > "${MCP_OUT}"
grep -q 'ssh:fbsd-loopback' "${MCP_OUT}"
grep -q 'periodic/daily/400.status-disks' "${MCP_OUT}"
grep -q 'save-entropy' "${MCP_OUT}"

echo "FREEBSD_VM_SMOKE_PASS"
