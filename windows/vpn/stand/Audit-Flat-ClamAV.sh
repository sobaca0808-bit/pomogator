#!/usr/bin/env bash
set -u
mkdir -p audit-results scan-input
exec > >(tee audit-results/CLAMAV-AUDIT.txt) 2>&1
echo "ISOLATED LINUX SCAN ONLY; no candidate execution; network disabled during scans"
archive="flat-stage/STAGING-ONLY-PomogatorVpn-0.4.8-B-win-x64.zip"
expected=567f0b2e5bd1af646232a7ac54dd46c33db5dd55583167977f6681a16533d749
if [ ! -f "$archive" ]; then echo "BLOCKER archive unavailable"; exit 1; fi
actual=$(sha256sum "$archive" | cut -d' ' -f1)
echo "CANDIDATE_SHA256 $actual"
if [ "$actual" != "$expected" ]; then echo "BLOCKER wrong archive"; exit 1; fi
cp -- "$archive" scan-input/
python3 - <<'PY'
import os, zipfile, stat, pathlib
src=pathlib.Path('scan-input/STAGING-ONLY-PomogatorVpn-0.4.8-B-win-x64.zip')
dest=pathlib.Path('scan-input/extracted').resolve()
dest.mkdir(exist_ok=True)
with zipfile.ZipFile(src) as z:
    seen=set()
    total=0
    for i in z.infolist():
        target=(dest/i.filename).resolve()
        if not target.is_relative_to(dest) or target==dest or '\\' in i.filename or ':' in i.filename or target.as_posix().casefold() in seen or stat.S_ISLNK(i.external_attr >> 16):
            raise SystemExit('BLOCKER unsafe zip entry')
        seen.add(target.as_posix().casefold())
        total+=i.file_size
        if total>1500000000 or len(seen)>100000:
            raise SystemExit('BLOCKER archive limit')
    z.extractall(dest)
    print('EXTRACTED',len(list(p for p in dest.rglob('*') if p.is_file())),'files; bytes',total)
PY
if [ "$?" -ne 0 ]; then exit 1; fi
# Official image carries signature database; no sample mounted during image pull/update.
image=clamav/clamav:stable
if ! docker pull "$image"; then echo "BLOCKER ClamAV image pull failed"; exit 2; fi
digest=$(docker image inspect "$image" --format '{{index .RepoDigests 0}}')
echo "CLAMAV_IMAGE_DIGEST $digest"
volume=clamav-audit-db
docker volume create "$volume" >/dev/null
timeout 180 docker run --rm --entrypoint freshclam --mount type=volume,source="$volume",target=/var/lib/clamav "$digest" --stdout
update_rc=$?
echo "FRESHCLAM_EXIT $update_rc"
# Scan with database volume seeded by official image, even if CDN update failed,
# but preserve version and date and explicitly report whether update worked.
db=(--mount type=volume,source="$volume",target=/var/lib/clamav,readonly)
if ! docker run --rm --network none --entrypoint clamscan "${db[@]}" "$digest" --version; then
    echo "DATABASE_VOLUME_UNAVAILABLE using preloaded image database (not updated)"
    db=()
    docker run --rm --network none --entrypoint clamscan "$digest" --version || exit 2
fi
docker run --rm --network none --entrypoint clamscan "${db[@]}" "$digest" --version | tee audit-results/CLAMAV-VERSION.txt
scan() {
    label=$1
    target=$2
    echo "CLAMAV_SCAN_BEGIN $label"
    docker run --rm --network none --read-only --tmpfs /tmp:rw,noexec,nosuid,size=2g --cap-drop ALL --security-opt no-new-privileges --entrypoint clamscan "${db[@]}" --mount type=bind,source="$PWD/scan-input",target=/scan,readonly "$digest" --recursive --infected --max-scantime=300000 --max-filesize=500M --max-scansize=1024M --max-files=100000 --max-recursion=30 --alert-exceeds-max=yes "$target" | tee "audit-results/clamav-$label.txt"
    local status=${PIPESTATUS[0]}
    echo "CLAMAV_SCAN_EXIT $label $status"
    if [ "$status" -gt 1 ]; then echo "SCAN_ERROR_OR_INCOMPLETE $label"; fi
}
scan archive /scan/STAGING-ONLY-PomogatorVpn-0.4.8-B-win-x64.zip
echo 'Extracted-file scan already completed in run 50642598760; repeat raw ZIP only with bounded longer time; no detection rules disabled.'
echo "No sample uploaded to scanner service. Results are not a guarantee of safety."
