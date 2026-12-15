#!/usr/bin/env bash
set -euo pipefail

if [[ "$(uname -s)" != Linux || ! -r /etc/os-release ]]; then
  printf 'Use this installer in the Debian, Ubuntu, or Raspberry Pi OS lab host.\n' >&2
  exit 1
fi
. /etc/os-release
case "${ID:-}" in
  debian|ubuntu|raspbian) ;;
  *)
    printf 'Install the prerequisites from the README for %s.\n' "${ID:-this distribution}" >&2
    exit 1
    ;;
esac
case "$(uname -m)" in
  aarch64|x86_64) ;;
  *) printf 'Use a 64-bit ARM or x86 Linux lab host.\n' >&2; exit 1 ;;
esac

packages=(ca-certificates curl git iperf3 iproute2 iputils-ping mininet
          openvswitch-switch python3 util-linux)
if ! command -v docker >/dev/null; then
  packages+=(docker.io)
fi
sudo apt-get update
sudo apt-get install -y "${packages[@]}"
sudo systemctl enable --now openvswitch-switch
if [[ " ${packages[*]} " == *" docker.io "* ]]; then
  sudo systemctl enable --now docker
fi
printf 'Tool versions:\n'
python3 --version
mn --version
ovs-vsctl --version | sed -n '1p'
docker --version
if ! docker info >/dev/null 2>&1; then
  printf 'Configure Docker access for your user using the README, then run the preflight.\n'
fi
