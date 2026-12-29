#!/bin/sh
# Только для гостя TEST.01. Не задерживаем штатные скрипты остановки.
trap '' HUP TERM
exec </dev/null >/dev/console 2>&1

stamp() {
    read -r uptime _ </proc/uptime
    printf 'REBOOT uptime=%s %s\n' "$uptime" "$*"
}

state() {
    if read -r _ _ status _ 2>/dev/null <"/proc/$1/stat"; then
        case "$status" in
            Z|X) status=exited ;;
            *) status=alive ;;
        esac
    else
        status=gone
    fi
}

xray=$(pidof xray) || exit 1
netifd=$(pidof netifd) || exit 1
stamp "watch pid=$$ xray=$xray netifd=$netifd"
stamp "shutdown" /etc/rc.d/K*

# fw4 не постоянный процесс. Наблюдаем таблицу ядра независимо от маршрутов.
watch_fw4() {
    previous=
    tick=0
    while :; do
        if tables=$(nft list tables 2>&1); then
            case "$tables" in
                *"table inet fw4"*) current=present ;;
                *) current=absent ;;
            esac
        else
            current="error $tables"
        fi
        if [ "$previous" != "$current" ] || [ "$tick" -eq 0 ]; then
            stamp "fw4=$current"
            previous=$current
        fi
        tick=$(( (tick + 1) % 4 ))
        # В этом образе BusyBox sleep принимает только целые секунды.
        /usr/bin/ucode -e 'sleep(50) || exit(1);' || return 1
    done
}
watch_fw4 &
fw_pid=$!
ip -ts -4 monitor link address route rule &
ip_pid=$!
last=
count=0
while :; do
    state "$xray"
    xs=$status
    state "$netifd"
    ns=$status
    # Читаем основную таблицу без запуска внешнего процесса на каждом проходе.
    routes=
    while read -r dev dst gateway _; do
        case "$dev" in
            Iface) continue ;;
        esac
        routes="$routes $dev:$dst:$gateway"
    done </proc/net/route
    current="xray=$xs netifd=$ns routes=$routes"
    if [ "$current" != "$last" ]; then
        stamp "$current"
        last=$current
        stamp "client $(ip -4 route get 192.168.1.2 2>&1)"
        stamp "rules $(ip -4 rule show 2>&1)"
        stamp "table100 $(ip -4 route show table 100 2>&1)"
        stamp "gate $(nft list set inet fw4 xray_ready 2>&1)"
        stamp "output $(nft list chain inet fw4 xray_dns_output 2>&1)"
    fi
    if [ "$count" -eq 0 ]; then
        kill -0 "$fw_pid" && kill -0 "$ip_pid" || exit 1
        stamp "heartbeat xray=$xs netifd=$ns"
    fi
    count=$(( (count + 1) % 10 ))
    /usr/bin/ucode -e 'sleep(20) || exit(1);' || exit 1
done
