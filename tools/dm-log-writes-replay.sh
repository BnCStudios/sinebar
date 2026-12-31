#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

usage() {
  cat <<'USAGE'
usage: dm-log-writes-replay.sh LOG
       dm-log-writes-replay.sh --execute --target TARGET --check PROGRAM LOG

Lists the FLUSH and FUA replay points of a dm-log-writes log in log order. The
first form is a dry run: it only reads LOG.

LOG is a dm-log-writes device, an image of one, or a text log with one entry
per line. Sectors are in units of the log's sector size:
  <index> <sector> <nr_sectors> <flags> [mark name]
  flags: NONE, or FLUSH, FUA, DISCARD, MARK, METADATA joined with |

--execute writes LOG to TARGET, a block device or an image file, and overwrites
its data. TARGET must hold what the logged device held when logging began. At
each replay point it runs PROGRAM TARGET ENTRIES KIND, and stops if that fails.
PROGRAM must not change TARGET. Mounting ext4 or running e2fsck -fy recovers the
journal, which writes, so do that on a copy or a snapshot.

A replay point includes its own entry. Text logs hold no data, so they cannot be
executed. Execution needs GNU coreutils and util-linux, plus write access to
TARGET.

Exit codes: 0 success, 1 bad log or failed replay, 2 bad arguments.
USAGE
}

die() {
  printf 'dm-log-writes-replay: %s\n' "$1" >&2
  exit "${2:-1}"
}

execute=0
target=
check=
log=
while [ "$#" -gt 0 ]; do
  case "$1" in
    --execute) execute=1 ;;
    --target | --check)
      [ "$#" -ge 2 ] && [ -n "$2" ] || die "$1 needs a value" 2
      if [ "$1" = --target ]; then target=$2; else check=$2; fi
      shift
      ;;
    -h | --help)
      usage
      exit 0
      ;;
    -*) die "unknown option: $1" 2 ;;
    *)
      [ -z "$log" ] || die "more than one LOG" 2
      log=$1
      ;;
  esac
  shift
done
[ -n "$log" ] || { usage >&2; exit 2; }
if [ "$execute" -eq 1 ]; then
  [ -n "$target" ] && [ -n "$check" ] || die "--execute needs --target and --check" 2
elif [ -n "$target$check" ]; then
  die "--target and --check need --execute" 2
fi
if [ ! -f "$log" ] && [ ! -b "$log" ]; then die "not a file or block device: $log"; fi
[ -r "$log" ] || die "cannot read $log"

size_of() {
  if [ -b "$1" ]; then blockdev --getsize64 "$1"; else stat -Lc %s -- "$1"; fi
}

require_idle_target() {
  local rows real
  real=$(realpath -- "$target")
  if [ -b "$target" ]; then
    rows=$(lsblk -nrpo NAME,MOUNTPOINT "$target") || die "cannot inspect $target"
    [[ "$rows" != *$'\n'* && "$rows" != *' '?* ]] || die "target is mounted or in use: $target"
  elif grep -qsxF -- "$real" /sys/block/loop*/loop/backing_file; then
    die "target is attached to a loop device: $target"
  fi
}

is_number() {
  [[ "$1" =~ ^(0|[1-9][0-9]{0,13})$ ]]
}

read_fields() {
  dd if="$log" bs=4096 skip="$1" count="$2" iflag=skip_bytes,count_bytes status=none |
    od -An -v --endian=little "-t$3"
}

points=0
visit_entry() {
  local index=$1 sector=$2 count=$3 flags=$4 data_at=$5 kind
  is_number "$sector" && is_number "$count" || die "entry $index: sector out of range"
  if [ "$execute" -eq 1 ] && [ "$count" -gt 0 ] && ((!(flags & 8))); then
    ((sector + count <= target_sectors)) || die "entry $index: write past the end of $target"
    if ((!(flags & 4))); then
      dd if="$log" of="$target" bs="$sector_size" skip="$data_at" seek="$sector" count="$count" conv=notrunc status=none
    elif [ -b "$target" ]; then
      blkdiscard -z -o $((sector * sector_size)) -l $((count * sector_size)) "$target"
    else
      fallocate --punch-hole -o $((sector * sector_size)) -l $((count * sector_size)) "$target"
    fi
  fi
  case $((flags & 3)) in
    0) return 0 ;;
    1) kind=FLUSH ;;
    2) kind=FUA ;;
    3) kind='FLUSH|FUA' ;;
  esac
  points=$((points + 1))
  printf 'point=%d entries=%d kind=%s\n' "$points" "$((index + 1))" "$kind"
  if [ "$execute" -eq 1 ]; then
    sync -- "$target"
    "$check" "$target" "$((index + 1))" "$kind" || die "check failed after $((index + 1)) entries"
    require_idle_target
  fi
}

parse_flags() {
  local name rest="$1|" bit
  flags=0
  [ "$1" != NONE ] || return 0
  while [ -n "$rest" ]; do
    name=${rest%%|*}
    rest=${rest#*|}
    case "$name" in
      FLUSH) bit=1 ;;
      FUA) bit=2 ;;
      DISCARD) bit=4 ;;
      MARK) bit=8 ;;
      METADATA) bit=16 ;;
      *) return 1 ;;
    esac
    ((!(flags & bit))) || return 1
    flags=$((flags | bit))
  done
}

replay_text() {
  local line index sector count names extra
  total=0
  while IFS= read -r line || [ -n "$line" ]; do
    [[ "$line" =~ ^[[:blank:]]*(#|$) ]] && continue
    read -r index sector count names extra <<< "$line"
    [ "$index" = "$total" ] || die "expected entry $total: not a text log, or entries are out of order"
    parse_flags "${names:-}" || die "entry $index: bad flags"
    [ -z "$extra" ] || ((flags & 8)) || die "entry $index: unexpected text after flags"
    visit_entry "$index" "$sector" "$count" "$flags" 0
    total=$((total + 1))
  done < "$log"
}

replay_binary() {
  local version log_sectors at=1 index sector count _data_len
  read -r _ version total <<< "$(read_fields 0 24 u8 | tr '\n' ' ')"
  sector_size=$(read_fields 24 4 u4 | tr -d ' ')
  [ "$version" = 1 ] || die "unsupported log version: ${version:-none}"
  is_number "${total:-x}" || die "bad entry count"
  case "$sector_size" in
    512 | 1024 | 2048 | 4096 | 8192 | 16384 | 32768 | 65536) ;;
    *) die "bad sector size: ${sector_size:-none}" ;;
  esac
  log_sectors=$(($(size_of "$log") / sector_size))
  if [ "$execute" -eq 1 ]; then target_sectors=$(($(size_of "$target") / sector_size)); fi
  for ((index = 0; index < total; index++)); do
    ((at < log_sectors)) || die "entry $index: log is truncated"
    read -r sector count flags _data_len <<< "$(read_fields $((at * sector_size)) 32 u8 | tr '\n' ' ')"
    is_number "$count" || die "entry $index: sector out of range"
    [[ "$flags" =~ ^[0-9]{1,2}$ ]] && ((flags < 32)) || die "entry $index: unknown flags: $flags"
    at=$((at + 1))
    if ((!(flags & 4))); then
      ((count <= log_sectors - at)) || die "entry $index: log is truncated"
    fi
    visit_entry "$index" "$sector" "$count" "$flags" "$at"
    if ((!(flags & 4))); then at=$((at + count)); fi
  done
}

if [ "$execute" -eq 1 ]; then
  if [ ! -f "$target" ] && [ ! -b "$target" ]; then die "target is not a file or block device: $target"; fi
  [ -w "$target" ] || die "cannot write $target"
  check=$(type -P -- "$check") || die "check is not an executable program"
  [ ! "$log" -ef "$target" ] || die "log and target are the same"
  if [ -b "$log" ] && [ -b "$target" ] && [ "$(stat -Lc %t:%T -- "$log")" = "$(stat -Lc %t:%T -- "$target")" ]; then
    die "log and target are the same"
  fi
  require_idle_target
fi

if [ "$(head -c 8 -- "$log" | od -An -v -tx1 | tr -d ' \n')" = 7268737766736a00 ]; then
  replay_binary
else
  [ -f "$log" ] || die "no dm-log-writes superblock on $log"
  [ "$execute" -eq 0 ] || die "a text log holds no data to execute"
  replay_text
fi
if [ "$execute" -eq 1 ] && [ "$points" -eq 0 ]; then die "log has no replay points, so nothing was checked"; fi
printf 'points=%d entries=%d\n' "$points" "$total"
