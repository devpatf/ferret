// Shell snippet an admin pastes on a target so its sshd trusts Ferret's target CA (TrustedUserCAKeys).
// The CA key is embedded, so the target does not need to reach Ferret's web port.

export const TARGET_CA_PATH = "/etc/ssh/ferret_target_ca.pub";

/** Normalises an authorized_keys line to "<type> <base64> ferret-target-ca"; null if it does not look like one. */
export function caKeyLine(line: string): string | null {
  const [type, b64] = line.trim().split(/\s+/);
  if (!type || !b64 || !/^(ssh-ed25519|ecdsa-sha2-nistp(256|384|521)|ssh-rsa|rsa-sha2-(256|512))$/.test(type) || !/^[A-Za-z0-9+/]+={0,2}$/.test(b64)) return null;
  return `${type} ${b64} ferret-target-ca`;
}

/**
 * Builds a `sudo sh -c '…'` snippet: writes the CA key, enables it via sshd_config.d when the main config includes
 * that directory (else prepends it to sshd_config, outside any Match block), validates with `sshd -t` before
 * reloading and finally reports whether sshd uses the key. Returns null for an unusable key.
 */
export function targetSetupScript(caLine: string): string | null {
  const key = caKeyLine(caLine);
  if (!key) return null;
  const p = TARGET_CA_PATH;
  const opt = `TrustedUserCAKeys ${p}`;
  return [
    `sudo sh -c 'set -e`,
    `printf "%s\\n" "${key}" > ${p}`,
    `if grep -qsE "^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\\.d/\\*\\.conf" /etc/ssh/sshd_config; then`,
    `  echo "${opt}" > /etc/ssh/sshd_config.d/ferret.conf`,
    `elif ! grep -qs "^${opt}" /etc/ssh/sshd_config; then`,
    `  sed -i "1i ${opt}" /etc/ssh/sshd_config`,
    `fi`,
    `sshd -t`,
    `systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || kill -HUP "$(cat /run/sshd.pid 2>/dev/null || cat /var/run/sshd.pid)"`,
    `sshd -T | grep -qi "^trustedusercakeys ${p}" && echo "OK: sshd trusts the Ferret target CA" || echo "WARNING: TrustedUserCAKeys is not active, check sshd -T"'`,
  ].join("\n");
}
