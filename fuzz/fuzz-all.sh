#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"

TARGET="$(rustc -vV | sed -n 's/^host: //p')"
STAMP='while IFS= read -r l; do printf "%s %s\n" "$EPOCHREALTIME" "$l"; done'

mapfile -t targets < <(cargo fuzz list)
cargo fuzz build --target "$TARGET"
mkdir -p logs

tmux new-session -d -s fuzz -x 300 -y 80
tmux set -t fuzz remain-on-exit on
tmux set -t fuzz default-shell /bin/bash

for t in "${targets[@]}"; do
    tmux split-window -t fuzz \
    "cargo fuzz run --target $TARGET $t -- -max_total_time=86400 2>&1 | $STAMP | tee logs/$t.log"
    tmux select-layout -t fuzz tiled
done

tmux kill-pane -t fuzz:0.0
tmux select-layout -t fuzz tiled
exec tmux attach -t fuzz