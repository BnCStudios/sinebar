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

The whole log is checked before the first write. TARGET must not be a symbolic
link, must keep its path during the replay, and must not share storage with LOG
through a hard link or a loop device. It is locked with flock when available.
Execution is refused if the backing file of any attached loop device cannot be
identified, for example because it was deleted or because losetup needs root.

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

pinned_log=/proc/self/fd/8
pinned_target=/proc/self/fd/9

pin_target() {
  [ ! -L "$target" ] || die "target is a symbolic link: $target"
  if [ ! -f "$target" ] && [ ! -b "$target" ]; then die "target is not a file or block device: $target"; fi
  [ -w "$target" ] || die "cannot write $target"
  exec 7< "$target"
  exec 9<> /proc/self/fd/7
  exec 7<&-
  require_pinned_target
  if type -P flock > /dev/null; then
    flock -w 5 9 || die "cannot lock $target"
  fi
}

require_pinned_target() {
  local named pinned
  named=$(stat -c %d:%i -- "$target" 2> /dev/null) || die "target path changed: $target"
  pinned=$(stat -Lc %d:%i "$pinned_target")
  [ "$named" = "$pinned" ] || die "target path changed: $target"
}

storage_of() {
  local dev ino major minor parent
  read -r dev ino major minor <<< "$(stat -Lc '%d %i %t %T' -- "$1")"
  [ -n "$minor" ] || die "cannot identify $1"
  if [ ! -b "$1" ]; then
    printf 'file:%s:%s ' "$dev" "$ino"
    return
  fi
  printf 'block:%d:%d ' "0x$major" "0x$minor"
  parent=/sys/dev/block/$((0x$major)):$((0x$minor))
  if [ -e "$parent/partition" ]; then
    parent=$(cat "$parent/../dev")
    if [ "${parent%%:*}" = 7 ]; then printf 'block:%s ' "$parent"; fi
  fi
}

list_loops() {
  local rows row name devno ino path major minor inode backing
  loop_devices=()
  loop_backings=()
  rows=$(losetup --list --noheadings --raw --output NAME,BACK-MAJ:MIN,BACK-INO,BACK-FILE) || die "cannot list loop devices"
  while IFS= read -r row; do
    [ -n "$row" ] || continue
    [[ "$row" =~ ^([^ ]+)\ ([^ ]*)\ ([^ ]*)\ (.*)$ ]] || die "cannot read loop device: $row"
    name=${BASH_REMATCH[1]}
    devno=${BASH_REMATCH[2]//\\x20/}
    ino=${BASH_REMATCH[3]//\\x20/}
    printf -v path %b "${BASH_REMATCH[4]}"
    [[ "$devno" =~ ^[0-9]+:[0-9]+$ && "$ino" =~ ^[0-9]+$ ]] ||
      die "cannot identify the backing file of loop device $name; try as root"
    major=${devno%:*}
    minor=${devno#*:}
    inode=$(((major & 0xfff) << 8 | minor & 0xff | (minor & ~0xff) << 12 | (major & ~0xfff) << 32)):$ino
    [ "$(stat -Lc %d:%i -- "$path" 2> /dev/null)" = "$inode" ] ||
      die "cannot resolve the backing path of loop device $name: $path"
    backing="file:$inode $(storage_of "$path")" || exit 1
    if [ -b "$name" ]; then name=$(storage_of "$name"); else name="loop:$name "; fi
    loop_devices+=("$name")
    loop_backings+=("$backing")
  done <<< "$rows"
}

shares_storage() {
  local id
  for id in $1; do
    [[ " $2" != *" $id "* ]] || return 0
  done
  return 1
}

resolve_storage() {
  local i grew=1
  storage=$(storage_of "$1") || exit 1
  while [ "$grew" -eq 1 ]; do
    grew=0
    for i in "${!loop_devices[@]}"; do
      if shares_storage "${loop_devices[i]}" "$storage" && [[ "$storage" != *"${loop_backings[i]}"* ]]; then
        storage+=" ${loop_backings[i]}"
        grew=1
      fi
    done
  done
}

require_idle_target() {
  local rows i storage
  if [ -b "$pinned_target" ]; then
    rows=$(lsblk -nrpo NAME,MOUNTPOINT "$(realpath -- "$pinned_target")") || die "cannot inspect $target"
    [[ "$rows" != *$'\n'* && "$rows" != *' '?* ]] || die "target is mounted or in use: $target"
  fi
  list_loops
  resolve_storage "$pinned_target"
  for i in "${!loop_devices[@]}"; do
    if ! shares_storage "${loop_devices[i]}" "$storage" && shares_storage "${loop_backings[i]}" "$storage"; then
      die "target is attached to a loop device: $target"
    fi
  done
}

require_separate_log() {
  local storage log_storage
  list_loops
  resolve_storage "$pinned_log"
  log_storage=$storage
  resolve_storage "$pinned_target"
  ! shares_storage "$log_storage" "$storage" || die "log and target are the same or share storage"
}

is_number() {
  [[ "$1" =~ ^(0|[1-9][0-9]{0,13})$ ]]
}

read_fields() {
  dd if="$log" bs=4096 skip="$1" count="$2" iflag=skip_bytes,count_bytes status=none |
    od -An -v --endian=little "-t$3"
}

points=0
report_point() {
  local kind
  case $(($2 & 3)) in
    0) return 1 ;;
    1) kind=FLUSH ;;
    2) kind=FUA ;;
    3) kind='FLUSH|FUA' ;;
  esac
  points=$((points + 1))
  printf 'point=%d entries=%d kind=%s\n' "$points" "$(($1 + 1))" "$kind"
  point_kind=$kind
}

plan=()
planned_points=0
visit_entry() {
  local index=$1 sector=$2 count=$3 flags=$4 data_at=$5
  is_number "$sector" && is_number "$count" || die "entry $index: sector out of range"
  if [ "$execute" -eq 0 ]; then
    report_point "$index" "$flags" || return 0
    return
  fi
  if ((count > 0 && !(flags & 8) && sector + count > target_sectors)); then
    die "entry $index: write past the end of $target"
  fi
  if ((flags & 3)); then planned_points=$((planned_points + 1)); fi
  plan+=("$sector $count $flags $data_at")
}

write_entry() {
  local sector=$1 count=$2 flags=$3 data_at=$4
  if ((count == 0 || flags & 8)); then return; fi
  if ((!(flags & 4))); then
    dd if="$log" of="$pinned_target" bs="$sector_size" skip="$data_at" seek="$sector" count="$count" conv=notrunc status=none
  elif [ -b "$pinned_target" ]; then
    blkdiscard -z -o $((sector * sector_size)) -l $((count * sector_size)) "$pinned_target"
  else
    fallocate --punch-hole -o $((sector * sector_size)) -l $((count * sector_size)) "$pinned_target"
  fi
}

execute_plan() {
  local index sector count flags data_at
  for index in "${!plan[@]}"; do
    read -r sector count flags data_at <<< "${plan[index]}"
    write_entry "$sector" "$count" "$flags" "$data_at"
    report_point "$index" "$flags" || continue
    sync -- "$pinned_target"
    require_pinned_target
    "$check" "$target" "$((index + 1))" "$point_kind" 8<&- 9>&- || die "check failed after $((index + 1)) entries"
    require_pinned_target
    require_idle_target
  done
  require_pinned_target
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
  local version log_sectors at=1 index sector count data_len
  read -r _ version total <<< "$(read_fields 0 24 u8 | tr '\n' ' ')"
  sector_size=$(read_fields 24 4 u4 | tr -d ' ')
  [ "$version" = 1 ] || die "unsupported log version: ${version:-none}"
  is_number "${total:-x}" || die "bad entry count"
  case "$sector_size" in
    512 | 1024 | 2048 | 4096 | 8192 | 16384 | 32768 | 65536) ;;
    *) die "bad sector size: ${sector_size:-none}" ;;
  esac
  log_sectors=$(($(size_of "$log") / sector_size))
  if [ "$execute" -eq 1 ]; then target_sectors=$(($(size_of "$pinned_target") / sector_size)); fi
  for ((index = 0; index < total; index++)); do
    ((at < log_sectors)) || die "entry $index: log is truncated"
    read -r sector count flags data_len <<< "$(read_fields $((at * sector_size)) 32 u8 | tr '\n' ' ')"
    is_number "$count" || die "entry $index: sector out of range"
    [[ "$flags" =~ ^[0-9]{1,2}$ ]] && ((flags < 32)) || die "entry $index: unknown flags: $flags"
    if ((flags & 8)); then
      is_number "$data_len" && ((data_len <= sector_size - 32)) || die "entry $index: mark data does not fit in its sector"
    fi
    at=$((at + 1))
    if ((!(flags & 4))); then
      ((count <= log_sectors - at)) || die "entry $index: log is truncated"
    fi
    visit_entry "$index" "$sector" "$count" "$flags" "$at"
    if ((!(flags & 4))); then at=$((at + count)); fi
  done
}

if [ "$execute" -eq 1 ]; then
  check=$(type -P -- "$check") || die "check is not an executable program"
  exec 8< "$log"
  log=$pinned_log
  pin_target
  require_separate_log
  require_idle_target
fi

if [ "$(head -c 8 -- "$log" | od -An -v -tx1 | tr -d ' \n')" = 7268737766736a00 ]; then
  replay_binary
else
  [ -f "$log" ] || die "no dm-log-writes superblock on $log"
  [ "$execute" -eq 0 ] || die "a text log holds no data to execute"
  replay_text
fi
if [ "$execute" -eq 1 ]; then
  [ "$planned_points" -gt 0 ] || die "log has no replay points, so nothing was checked"
  execute_plan
fi
printf 'points=%d entries=%d\n' "$points" "$total"
