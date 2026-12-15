#!/usr/bin/env bash
# CI-only Developer ID material for the macOS desktop release job (#62).
#
#   ci-macos-signing.sh setup     temporary keychain + profile + notary key from secrets
#   ci-macos-signing.sh cleanup   delete them (run with `if: always()`)
#
# Secrets (repository Actions secrets, passed as environment variables):
#   MACOS_DEVELOPER_ID_P12_BASE64      Developer ID Application certificate + key (.p12, base64)
#   MACOS_DEVELOPER_ID_P12_PASSWORD    its export password
#   MACOS_COMPANION_PROFILE_BASE64     Vaultwarden_companion.provisionprofile (base64)
#   APPLE_NOTARY_API_KEY_P8_BASE64     App Store Connect API key (.p8, base64)
#   APPLE_NOTARY_API_KEY_ID            its key id
#   APPLE_NOTARY_API_ISSUER_ID         its issuer id
#   MACOS_DEVELOPER_ID_INSTALLER_P12_BASE64    Developer ID Installer certificate + key (.p12, base64;
#                                              signs the provider .pkg, #105)
#   MACOS_DEVELOPER_ID_INSTALLER_P12_PASSWORD  its export password
# MACOS_REQUIRE_DEVELOPER_ID=true (repository variable) requires all eight.
# None set (forks, pull requests): the development build, with a notice. The
# signing three must be all set or all unset; so must the notary three and the
# installer two. Without the installer two the provider .pkg is skipped
# (scripts/macos-provider-pkg.py release). Values are never printed. Refuses to run outside GitHub Actions: it changes the
# runner user's keychain search list.
set -euo pipefail
team=${MACOS_TEAM_ID:-9884BZY594}
[[ "${GITHUB_ACTIONS:-}" == true && -n "${RUNNER_TEMP:-}" && -n "${GITHUB_ENV:-}" ]] || { echo 'ci-macos-signing.sh runs only in GitHub Actions' >&2; exit 2; }
material="$RUNNER_TEMP/developer-id"
keychain="$material/signing.keychain-db"
# SHA-256 of Apple's "Developer ID Certification Authority" (OU=G2), as Apple
# publishes it at https://www.apple.com/certificateauthority/.
developer_id_g2_sha256=f16cd3c54c7f83cea4bf1a3e6a0819c8aaa8e4a1528fd144715f350643d2df3a

present() { local n=0 name; for name in "$@"; do [[ -n "${!name:-}" ]] && n=$((n + 1)); done; echo "$n"; }

setup() {
  local signing notary installer password identities count name missing=()
  signing=$(present MACOS_DEVELOPER_ID_P12_BASE64 MACOS_DEVELOPER_ID_P12_PASSWORD MACOS_COMPANION_PROFILE_BASE64)
  notary=$(present APPLE_NOTARY_API_KEY_P8_BASE64 APPLE_NOTARY_API_KEY_ID APPLE_NOTARY_API_ISSUER_ID)
  installer=$(present MACOS_DEVELOPER_ID_INSTALLER_P12_BASE64 MACOS_DEVELOPER_ID_INSTALLER_P12_PASSWORD)
  if [[ "${MACOS_REQUIRE_DEVELOPER_ID:-}" == true && ( "$signing" -ne 3 || "$notary" -ne 3 || "$installer" -ne 2 ) ]]; then
    for name in MACOS_DEVELOPER_ID_P12_BASE64 MACOS_DEVELOPER_ID_P12_PASSWORD MACOS_COMPANION_PROFILE_BASE64 \
                APPLE_NOTARY_API_KEY_P8_BASE64 APPLE_NOTARY_API_KEY_ID APPLE_NOTARY_API_ISSUER_ID \
                MACOS_DEVELOPER_ID_INSTALLER_P12_BASE64 MACOS_DEVELOPER_ID_INSTALLER_P12_PASSWORD; do
      [[ -n "${!name:-}" ]] || missing+=("$name")
    done
    echo "::error::MACOS_REQUIRE_DEVELOPER_ID is true: all eight Developer ID signing, installer and notary secrets are required; missing: ${missing[*]} (docs/desktop-installation.md, Release workflow secrets)"
    exit 1
  fi
  if [[ "$signing" -eq 0 ]]; then
    echo '::notice::Developer ID signing secrets are not set: building the development (ad hoc) macOS archive; signing and notarization skipped'
    [[ "$notary" -eq 0 ]] || echo '::warning::notary secrets are set but signing secrets are not; notarization skipped'
    [[ "$installer" -eq 0 ]] || echo '::warning::installer signing secrets are set but signing secrets are not; the provider .pkg is skipped'
    return 0
  fi
  [[ "$signing" -eq 3 ]] || { echo '::error::set all of MACOS_DEVELOPER_ID_P12_BASE64, MACOS_DEVELOPER_ID_P12_PASSWORD and MACOS_COMPANION_PROFILE_BASE64, or none'; exit 1; }
  [[ "$notary" -eq 0 || "$notary" -eq 3 ]] || { echo '::error::set all of APPLE_NOTARY_API_KEY_P8_BASE64, APPLE_NOTARY_API_KEY_ID and APPLE_NOTARY_API_ISSUER_ID, or none'; exit 1; }
  [[ "$installer" -eq 0 || "$installer" -eq 2 ]] || { echo '::error::set both MACOS_DEVELOPER_ID_INSTALLER_P12_BASE64 and MACOS_DEVELOPER_ID_INSTALLER_P12_PASSWORD, or neither'; exit 1; }
  umask 077
  rm -rf "$material"; mkdir -p "$material"
  password=$(/usr/bin/openssl rand -hex 32)
  /usr/bin/security create-keychain -p "$password" "$keychain"
  /usr/bin/security set-keychain-settings -lut 7200 "$keychain"
  /usr/bin/security unlock-keychain -p "$password" "$keychain"
  printf '%s' "$MACOS_DEVELOPER_ID_P12_BASE64" | /usr/bin/base64 --decode > "$material/identity.p12"
  # -x: the private key is not extractable from the temporary keychain.
  /usr/bin/security import "$material/identity.p12" -k "$keychain" -f pkcs12 -x -P "$MACOS_DEVELOPER_ID_P12_PASSWORD" -T /usr/bin/codesign >/dev/null
  rm -f "$material/identity.p12"
  if [[ "$installer" -eq 2 ]]; then
    printf '%s' "$MACOS_DEVELOPER_ID_INSTALLER_P12_BASE64" | /usr/bin/base64 --decode > "$material/installer.p12"
    /usr/bin/security import "$material/installer.p12" -k "$keychain" -f pkcs12 -x -P "$MACOS_DEVELOPER_ID_INSTALLER_P12_PASSWORD" \
      -T /usr/bin/productbuild -T /usr/bin/productsign >/dev/null
    rm -f "$material/installer.p12"
  fi
  # Developer ID certificates are issued under Apple's G2 intermediate, which
  # macOS does not ship (Xcode adds it to the login keychain; GitHub's hosted
  # images have it). Without it a self-hosted runner finds no valid identity.
  local g2 g2_sha
  g2="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/.github/ci/apple-developer-id-g2.pem"
  g2_sha=$(/usr/bin/openssl x509 -in "$g2" -outform der | /usr/bin/shasum -a 256 | /usr/bin/awk '{print $1}')
  [[ "$g2_sha" == "$developer_id_g2_sha256" ]] || { echo '::error::.github/ci/apple-developer-id-g2.pem is not the pinned Apple Developer ID G2 intermediate'; exit 1; }
  # A runner that already has it (the self-hosted GUI template keeps it in its
  # System keychain) refuses a second copy as "already exists": import only when
  # no keychain on the default search list holds it.
  if /usr/bin/security find-certificate -a -Z -c 'Developer ID Certification Authority' 2>/dev/null \
      | /usr/bin/grep -qi "SHA-256 hash: $developer_id_g2_sha256"; then
    echo 'Apple Developer ID G2 intermediate already present on this runner'
  else
    /usr/bin/security import "$g2" -k "$keychain" -t cert -f pemseq >/dev/null
  fi
  /usr/bin/security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$password" "$keychain" >/dev/null
  # Search list: the temporary keychain first, then the runner's own.
  local existing=() line
  while IFS= read -r line; do
    line=${line#"${line%%[![:space:]]*}"}; line=${line#\"}; line=${line%\"}
    [[ -n "$line" ]] && existing+=("$line")
  done < <(/usr/bin/security list-keychains -d user)
  /usr/bin/security list-keychains -d user -s "$keychain" ${existing[@]+"${existing[@]}"}
  identities=$(/usr/bin/security find-identity -v -p codesigning "$keychain" \
    | /usr/bin/awk -v team="($team)\"" '/"Developer ID Application: / && index($0, team) {print $2}' | /usr/bin/sort -u)
  count=$(printf '%s' "$identities" | /usr/bin/grep -c . || true)
  [[ "$count" -eq 1 ]] || { echo "::error::the .p12 must hold exactly one Developer ID Application identity of team $team (found $count)"; exit 1; }
  printf '%s' "$MACOS_COMPANION_PROFILE_BASE64" | /usr/bin/base64 --decode > "$material/companion.provisionprofile"
  # No MACOS_SIGNING_KEYCHAIN: codesign --keychain and productbuild --keychain
  # build the certificate chain from that one keychain, so they cannot reach
  # Apple Root CA and fail with "unable to build chain to self-signed root"
  # (errSecInternalComponent). The identity is named by its SHA-1 and the
  # temporary keychain is first on the search list, so the search list finds it.
  {
    echo "MACOS_SIGNING_IDENTITY=$identities"
    echo "MACOS_TEAM_ID=$team"
    echo "MACOS_PROVISIONING_PROFILE=$material/companion.provisionprofile"
  } >> "$GITHUB_ENV"
  if [[ "$installer" -eq 2 ]]; then
    # productbuild --sign takes the identity's name; exactly one of this team.
    identities=$(/usr/bin/security find-identity -v "$keychain" \
      | /usr/bin/awk -v team="($team)\"" -F'"' '/"Developer ID Installer: / && index($0, team) {print $2}' | /usr/bin/sort -u)
    count=$(printf '%s' "$identities" | /usr/bin/grep -c . || true)
    [[ "$count" -eq 1 ]] || { echo "::error::the installer .p12 must hold exactly one Developer ID Installer identity of team $team (found $count)"; exit 1; }
    echo "MACOS_INSTALLER_SIGNING_IDENTITY=$identities" >> "$GITHUB_ENV"
    echo "Developer ID Installer identity configured for the provider .pkg"
  else
    echo '::warning::installer signing secrets are not set: the provider .pkg will not be built'
  fi
  if [[ "$notary" -eq 3 ]]; then
    printf '%s' "$APPLE_NOTARY_API_KEY_P8_BASE64" | /usr/bin/base64 --decode > "$material/AuthKey.p8"
    {
      echo "MACOS_NOTARY_KEY_PATH=$material/AuthKey.p8"
      echo "MACOS_NOTARY_KEY_ID=$APPLE_NOTARY_API_KEY_ID"
      echo "MACOS_NOTARY_ISSUER_ID=$APPLE_NOTARY_API_ISSUER_ID"
    } >> "$GITHUB_ENV"
    echo "Developer ID signing (team $team) and notarization configured"
  else
    echo '::warning::notary secrets are not set: the macOS archive will be Developer ID signed but NOT notarized'
  fi
}

cleanup() {
  if [[ -f "$keychain" ]]; then
    /usr/bin/security delete-keychain "$keychain" || true
  fi
  rm -rf "$material"
}

case "${1:-}" in
  setup) setup ;;
  cleanup) cleanup ;;
  *) echo 'usage: ci-macos-signing.sh setup|cleanup' >&2; exit 2 ;;
esac
