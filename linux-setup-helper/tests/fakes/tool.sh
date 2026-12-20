#!/bin/sh
# Every system tool of the helper's tests, by the name of the link it is run through:
# ROOT/usr/{bin,sbin}/<tool>. It works on ROOT/etc/passwd and group, and runs with
# an empty environment like the real ones. ROOT/.fail-<tool> holds shell code to run
# first (to fail, hang or flood). ROOT/etc/passwd.network holds accounts that only a
# lookup without `-s files` sees. Ownership needs root, so systemd-tmpfiles records it
# in ROOT/.owners instead.
tool=${0##*/}
root=${0%/usr/*}
passwd=$root/etc/passwd
group=$root/etc/group
if [ "$tool" != getent ]; then
  echo "$tool $*" >>"$root/.calls"
  # PWD, OLDPWD, SHLVL and _ are the shell's own.
  env | grep -vE '^(PWD|OLDPWD|SHLVL|_)=' >>"$root/.environment"
fi
[ -f "$root/.fail-$tool" ] && . "$root/.fail-$tool"

# No -i: it differs between GNU and BSD sed.
edit() { sed "$1" "$2" >"$2.new" && mv "$2.new" "$2"; }
gid() { awk -F: -v n="$1" '$1 == n {print $3}' "$group"; }
uid() { awk -F: -v n="$1" '$1 == n {print $3}' "$passwd"; }

join() { # USER GROUP
  [ -n "$(gid "$2")" ] || echo "$2:x:989:" >>"$group"
  awk -F: -v g="$2" '$1 == g {print "," $4 ","}' "$group" | grep -q ",$1," && return
  edit "s/^\($2:x:[0-9]*:\)\(..*\)\$/\1\2,$1/; s/^\($2:x:[0-9]*:\)\$/\1$1/" "$group"
}

case $tool in
getent)
  network=$passwd.network
  [ "$1 $2" = "-s files" ] && network= && shift 2
  [ -f "$network" ] || network=
  if [ "$1" = passwd ]; then file=$passwd; else file=$group network=; fi
  line=$(awk -F: -v k="$2" '$1 == k || $3 == k {print; exit}' "$file" $network)
  [ -n "$line" ] || exit 2
  echo "$line"
  ;;
systemd-sysusers)
  while read -r type name rest; do
    case $type in
    u)
      [ -n "$(uid "$name")" ] && continue
      next=$(awk -F: '$3 >= 900 && $3 < 1000 {n++} END {print 989 - n}' "$passwd")
      gecos=${rest#*\"} && gecos=${gecos%%\"*}
      rest=${rest##*\" }
      echo "$name:x:$next:" >>"$group"
      echo "$name:x:$next:$next:$gecos:${rest% *}:${rest#* }" >>"$passwd"
      ;;
    m) join "$name" "$rest" ;;
    esac
  done <"$1"
  ;;
systemd-tmpfiles)
  [ "$1" = --create ] || exit 64
  while read -r type path mode user owner _; do
    [ "$type" = d ] || continue
    mkdir -p "$root$path" && chmod "$mode" "$root$path"
    case $user in *[!0-9]*) user=$(uid "$user") ;; esac
    echo "$path $user $(gid "$owner")" >>"$root/.owners"
  done <"$2"
  ;;
gpasswd)
  case $1 in
  --add) join "$2" "$3" ;;
  --delete) edit "/^$3:/{s/:$2\$/:/; s/:$2,/:/; s/,$2\$//; s/,$2,/,/;}" "$group" ;;
  esac
  ;;
groupdel) edit "/^$1:/d" "$group" ;;
userdel)
  edit "/^$1:/d" "$passwd"
  edit "/^$1:/d; s/:$1\$/:/; s/:$1,/:/; s/,$1\$//; s/,$1,/,/" "$group"
  ;;
esac
