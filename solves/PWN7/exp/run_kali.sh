#!/usr/bin/env bash
# Collision-proof Kali runner: unique temp names per invocation (PID + ns).
VMRUN="/d/gongju/VMware/vmrun.exe"
VMX="D:/an_zhuang_bao/kali-linux-2025.2-vmware-amd64/kali-linux-2025.2-vmware-amd64.vmwarevm/kali-linux-2025.2-vmware-amd64.vmx"
GUEST_USER="kali"
GUEST_PASS="kali"

TS="$(date +%s%N)_$$"
HOST_CMD="C:/Users/root/_rk_cmd_${TS}.sh"
HOST_OUT="C:/Users/root/_rk_out_${TS}.txt"
GUEST_CMD="/tmp/_rk_cmd_${TS}.sh"
GUEST_OUT="/tmp/_rk_out_${TS}.txt"

if [ $# -ge 1 ] && [ -f "$1" ]; then
  cp "$1" "$HOST_CMD"
else
  printf '%s\n' "$1" > "$HOST_CMD"
fi

MSYS_NO_PATHCONV=1 "$VMRUN" -T ws -gu "$GUEST_USER" -gp "$GUEST_PASS" \
  CopyFileFromHostToGuest "$VMX" "$HOST_CMD" "$GUEST_CMD" >/dev/null 2>&1 || {
    echo "[run_kali] upload failed" >&2; rm -f "$HOST_CMD"; exit 1; }

MSYS_NO_PATHCONV=1 "$VMRUN" -T ws -gu "$GUEST_USER" -gp "$GUEST_PASS" \
  runProgramInGuest "$VMX" /bin/sh -c "bash $GUEST_CMD > $GUEST_OUT 2>&1" >/dev/null 2>&1

MSYS_NO_PATHCONV=1 "$VMRUN" -T ws -gu "$GUEST_USER" -gp "$GUEST_PASS" \
  CopyFileFromGuestToHost "$VMX" "$GUEST_OUT" "$HOST_OUT" >/dev/null 2>&1 || {
    echo "[run_kali] copy-back failed" >&2; rm -f "$HOST_CMD"; exit 1; }

cat "$HOST_OUT" 2>/dev/null
rm -f "$HOST_CMD" "$HOST_OUT"
