#!/usr/bin/env bash
set -euo pipefail

EVIDENCE=/evidence
AGE=3
MAC_A=02:00:00:00:00:0a
MAC_B=02:00:00:00:00:0b
MAC_C=02:00:00:00:00:0c
IP_A=192.0.2.11
IP_B=192.0.2.12
IP_C=192.0.2.13

connect_host() {
    local host=$1 port=$2 mac=$3 address=$4
    ip netns add "$host"
    ip link add "$port" netns fabric type veth peer name eth0 netns "$host"
    ip -n "$host" link set lo up
    ip -n "$host" link set eth0 address "$mac" addrgenmode none up
    ip -n "$host" addr add "$address/24" dev eth0
    ip -n fabric link set "$port" addrgenmode none up
    printf '%s via %s  %s  %s/24\n' "$host" "$port" "$mac" "$address"
}

setup() {
    local port state attempt
    echo 'Three-Port Learning Switch | Linux Ethernet lab'
    echo "UTC start: $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    echo "Runtime: $(python3 --version), $(uname -sm)"
    ip netns add fabric
    connect_host host-a p1 "$MAC_A" "$IP_A"
    connect_host host-b p2 "$MAC_B" "$IP_B"
    connect_host host-c p3 "$MAC_C" "$IP_C"
    ip -n host-a neigh replace "$IP_B" lladdr "$MAC_B" nud permanent dev eth0
    ip -n host-b neigh replace "$IP_A" lladdr "$MAC_A" nud permanent dev eth0
    echo 'Fabric ports (unnumbered):'
    for port in p1 p2 p3; do
        for ((attempt=0; attempt<40; attempt++)); do
            state=$(ip -n fabric -br addr show dev "$port")
            if [[ $state =~ [[:space:]]UP[[:space:]]*$ ]]; then
                break
            fi
            sleep 0.05
        done
        printf '%s\n' "$state"
        if [[ ! $state =~ [[:space:]]UP[[:space:]]*$ ]]; then
            echo "Expected $port to be up and unnumbered" >&2
            return 1
        fi
    done
}

probe() {
    ip netns exec "$1" ping -n -4 -c 1 -W 1 -e "$2" "$IP_B"
}

wait_for_log() {
    local pid=$1 log=$2 marker=$3 attempt
    for ((attempt=0; attempt<100; attempt++)); do
        if grep -Fq -- "$marker" "$log"; then
            return 0
        fi
        if ! kill -0 "$pid" 2>/dev/null; then
            break
        fi
        sleep 0.05
    done
    cat "$log" >&2
    echo "Timed out waiting for: $marker" >&2
    return 1
}

cleanup() {
    local pid
    for pid in "${capture_b:-}" "${capture_c:-}" "${switch_pid:-}"; do
        if [[ -n $pid ]]; then
            kill -TERM "$pid" 2>/dev/null || true
            wait "$pid" 2>/dev/null || true
        fi
    done
    rm -rf -- "$logs"
}

capture() {
    local port=$1 file=$2
    exec ip netns exec fabric tcpdump -Z root -p -i "$port" --immediate-mode -U -w "$file"
}

expect_count() {
    local log=$1 match=$2 expected=$3 count
    count=$(grep -Fc -- "$match" "$log" || true)
    if [[ $count != "$expected" ]]; then
        printf 'Expected %s occurrence(s) of "%s" in %s, found %s\n' "$expected" "$match" "$log" "$count" >&2
        return 1
    fi
}

demo() {
    setup
    logs=$(mktemp -d)
    trap cleanup EXIT
    local switch_log="$EVIDENCE/switch.log" b_pcap="$EVIDENCE/port-p2.pcap" c_pcap="$EVIDENCE/port-p3.pcap"

    (capture p2 "$b_pcap") >"$logs/capture-p2" 2>&1 &
    capture_b=$!
    (capture p3 "$c_pcap") >"$logs/capture-p3" 2>&1 &
    capture_c=$!
    wait_for_log "$capture_b" "$logs/capture-p2" 'listening on'
    wait_for_log "$capture_c" "$logs/capture-p3" 'listening on'

    printf '\nControl | Host A probes B (ICMP ID 1000) with the switch stopped\n'
    local status=0 id port
    probe host-a 1000 || status=$?
    if [[ $status != 1 ]]; then
        echo "Expected ping timeout (status 1), got $status" >&2
        return 1
    fi

    ip netns exec fabric python3 /lab/switch.py --aging-seconds "$AGE" p1 p2 p3 >"$switch_log" 2>&1 &
    switch_pid=$!
    wait_for_log "$switch_pid" "$switch_log" 'READY'

    printf '\nCold table | Host A probes B (ICMP ID 1001)\n'
    probe host-a 1001
    printf '\nWarm table | Host A probes B again (ICMP ID 1002)\n'
    probe host-a 1002

    printf '\nIdle table | Wait for B to age out, then probe B (ICMP ID 1003)\n'
    wait_for_log "$switch_pid" "$switch_log" "AGE mac=$MAC_B port=p2"
    probe host-a 1003

    printf '\nBroadcast | Host C discovers B with ARP, then probes it (ICMP ID 1004)\n'
    probe host-c 1004

    kill -TERM "$capture_b" "$capture_c"
    wait "$capture_b"
    wait "$capture_c"
    capture_b=
    capture_c=
    echo
    for port in p2 p3; do
        printf '%s: ' "$port"
        grep -Fx '0 packets dropped by kernel' "$logs/capture-$port"
    done

    for port in p2 p3; do
        printf '\nFull capture at %s (UTC, MAC headers included)\n' "$port"
        TZ=UTC tcpdump -Z root -n -n -e -r "$EVIDENCE/port-$port.pcap" >"$logs/$port"
        cat "$logs/$port"
    done

    expect_count "$logs/p2" 'echo request, id 1000,' 0
    expect_count "$logs/p3" 'echo request, id 1000,' 0
    for id in 1001 1002 1003; do
        expect_count "$logs/p2" "echo request, id $id," 1
        expect_count "$logs/p2" "echo reply, id $id," 1
        expect_count "$logs/p3" "echo reply, id $id," 0
    done
    expect_count "$logs/p3" 'echo request, id 1001,' 1
    expect_count "$logs/p3" 'echo request, id 1002,' 0
    expect_count "$logs/p3" 'echo request, id 1003,' 1
    expect_count "$logs/p2" "ff:ff:ff:ff:ff:ff, ethertype ARP" 1
    expect_count "$logs/p2" "Request who-has $IP_B tell $IP_C" 1
    expect_count "$logs/p3" "Reply $IP_B is-at $MAC_B" 1
    expect_count "$switch_log" "src=$MAC_A dst=$MAC_B type=0x0800 decision=unknown-unicast egress=p2,p3" 2
    expect_count "$switch_log" "src=$MAC_A dst=$MAC_B type=0x0800 decision=known-unicast egress=p2" 1
    expect_count "$switch_log" 'type=0x0806 decision=broadcast egress=p1,p2' 1
    printf '\nPASS: switch-off control, learning, selective forwarding, aging, and ARP broadcast.\n'
}

case ${1:-demo} in
    demo)
        mkdir -p "$EVIDENCE"
        demo 2>&1 | tee "$EVIDENCE/terminal.txt"
        ;;
    live)
        setup
        exec ip netns exec fabric python3 /lab/switch.py --aging-seconds "$AGE" p1 p2 p3
        ;;
    *)
        echo "Usage: $0 [demo|live]" >&2
        exit 2
        ;;
esac
