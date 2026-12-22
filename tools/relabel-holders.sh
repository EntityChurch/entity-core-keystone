# relabel-holders.sh — sourced. `relabel_holders <repo-root>` prints one line per running container that mounts
# the repo AND can relabel it: "    <id12>  <image>". Empty output means no relabel race is possible.
#
# WHY. run-cohort-census.sh and run-axis-sweep.sh refuse to start beside a container holding this repo, because two
# containers relabeling one host path with ':Z' race: the loser's report write fails with 'permission denied' and the
# stale file on disk reads as a result. That guard used to count EVERY container mounting the repo. Since every
# harness mounts with `--security-opt label=disable` (zlabel-gate, strict at 0), our own containers cannot relabel,
# and the guard only blocked runs that were safe: on 2026-12-10 an S3 sweep refused to start beside a lean S2
# container that held the repo with label=disable. So a container started with label=disable is not a holder.
# A container without it still is, whatever its mount options say: refusing in that case is the conservative choice.
#
# Matching is on `podman inspect`, never `podman ps --format {{.Mounts}}`, which prints the CONTAINER-side path and
# can never match; `label=disable` is read from .HostConfig.SecurityOpt (measured 2026-12-10, podman on Fedora 43).
relabel_holders() {
  command -v podman >/dev/null 2>&1 || return 0
  podman ps -q 2>/dev/null | xargs -r podman inspect \
      --format '{{.Id}} {{.Config.Image}} SO={{.HostConfig.SecurityOpt}} {{range .Mounts}}{{.Source}} {{end}}' 2>/dev/null \
    | awk -v r="$1" 'index($0, r) { so = $0; sub(/.*SO=\[/, "", so); sub(/\].*/, "", so)
                                    if (so !~ /(^| )label=disable( |$)/) printf "    %.12s  %s\n", $1, $2 }'
}
