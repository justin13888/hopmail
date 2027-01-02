#!/usr/bin/env bash
# Everything the machines need, before any of them starts: what's downloaded, checked against its
# hash, and the images and charts of this tree in a registry of their own.
#
#   cluster/build.sh [--plant]    into target/cluster
#   cluster/build.sh clean        removes the images it made or pulled, unless a container needs them
#
# --plant builds the server with plant.patch: one that loses mail in a power cut. run.sh calls this, and
# sees to it that no two of them run at once.
set -euo pipefail
cd "$(dirname "$0")/.."

out=target/cluster
machines=localhost/hopmail-cluster-machines
# The same code under two versions, to upgrade from one to the other and back.
versions=(0.0.0-cluster.1 0.0.0-cluster.2)
plant=
[[ ${1:-} != --plant ]] || plant=1
# Flux's images by digest. They get the tags that its manifests ask for.
controllers=(
  "source-controller:v1.10.3 sha256:95176e94eee32d5b341b68be50c593ba43ce4952ae1d106bfb3678a11b5d5fa8"
  "helm-controller:v1.7.3 sha256:baf945ad2f092b516689f6881eeae30153ece4793fb46bf5a629da355a7a784b"
)

say() { echo "cluster: $*"; }

if [[ ${1:-} == clean ]]; then
  if [[ -n $(podman ps -aq --filter label=org.hopmail.cluster) ]]; then
    say "the images stay: machines of another checkout are still there"
    exit
  fi
  # Everything that's built here has the label, as have the layers it's built from.
  podman images -aq --filter label=org.hopmail.cluster | sort -u | xargs -r podman rmi -f >/dev/null
  pulled=()
  for controller in "${controllers[@]}"; do
    read -r name digest <<<"$controller"
    pulled+=("ghcr.io/fluxcd/${name%:*}@$digest")
  done
  while read -r _ image _; do pulled+=("${image/:*@/@}"); done < <(grep ^FROM cluster/Containerfile)
  for image in "${pulled[@]}"; do
    if podman image exists "$image"; then
      podman rmi "$image" >/dev/null || say "$image stays"
    fi
  done
  exit
fi
mkdir -p "$out/assets"

fetch() {
  local file=$out/assets/$1 url=$2 sum=$3
  if [[ ! -e $file ]]; then
    say "fetching $1"
    curl -fsSL --retry 3 -o "$file.part" "$url"
    mv "$file.part" "$file"
  fi
  if ! sha256sum --quiet -c - <<<"$sum  $file"; then
    rm -f "$file"
    say "$1 isn't what's pinned here" >&2
    return 1
  fi
}
alpine=https://dl-cdn.alpinelinux.org/alpine/v3.25/releases/cloud
k3s=https://github.com/k3s-io/k3s/releases/download/v1.37.4%2Bk3s1
flux=https://github.com/fluxcd/flux2/releases/download/v2.10.2
fetch alpine.qcow2 "$alpine/alpine-3.25.1-x86_64-tiny-r0.qcow2" 3bfc2503105730ceeb944f32ee1917f4215a6c1ad892deeb762ae5078a67b6d6
fetch k3s "$k3s/k3s" ad6b0a993104a25431e33689048daa021c446e0dbe084da22ab3efe4cea65107
fetch k3s-airgap-images-amd64.tar.zst "$k3s/k3s-airgap-images-amd64.tar.zst" 9bd1081c012605c23abab108706f6b6e6a21901018c7525ae189893dbfe7dc08
fetch flux.yaml "$flux/install.yaml" 428a968ef6b2bcb3c2b9b99ec03add8cf2384374c2df3fedb2e8c32e3c8fc374

for controller in "${controllers[@]}"; do
  read -r name digest <<<"$controller"
  grep -q "image: ghcr.io/fluxcd/$name\$" "$out/assets/flux.yaml" || { say "Flux doesn't ask for $name" >&2 && exit 1; }
  podman image exists "ghcr.io/fluxcd/${name%:*}@$digest" || podman pull -q "ghcr.io/fluxcd/${name%:*}@$digest" >/dev/null
done
podman build -q --layer-label org.hopmail.cluster=machines -t "$machines" cluster >/dev/null

# The product's images, from a copy of what's tracked here. Cargo judges by the time of a file, and
# the cache of the Containerfile's build is shared with every other checkout and with planted source,
# so each file is made new, and the cache is a directory of this checkout.
image() {
  local variant=$1 target=$2 copy=$out/source-$1 cache=$PWD/$out/cargo-$1
  if [[ ! -e $copy.done ]]; then
    rm -rf "$copy" && mkdir -p "$copy" "$cache"
    git ls-files -z -- Cargo.toml Cargo.lock Containerfile .containerignore crates |
      tar -c --null -T - | tar -x -m -C "$copy"
    sed -i '\#^ *--mount=type=cache,target=/src/target \\$#d' "$copy/Containerfile"
    if cmp -s Containerfile "$copy/Containerfile" || grep -q /src/target "$copy/Containerfile"; then
      say "the Containerfile has another cache" >&2 && exit 1
    fi
    if [[ $variant == planted ]]; then
      # Outside any repository, or git would leave out what it thinks is ignored.
      GIT_CEILING_DIRECTORIES=$(realpath "$out") git -C "$copy" apply "$(realpath cluster/plant.patch)"
      ! diff -rq "$copy/crates" crates >/dev/null ||
        { say "the patch changed nothing" >&2 && exit 1; }
    fi
    touch "$copy.done"
  fi
  say "building the image of $target ($variant)"
  podman build -q -f "$copy/Containerfile" --target "$target" -t "localhost/hopmail-cluster-$target:$variant" \
    --label org.hopmail.cluster=product --layer-label org.hopmail.cluster=product -v "$cache:/src/target:z" "$copy" \
    >/dev/null 2>"$copy.log" || { tail -n 30 "$copy.log" >&2 && return 1; }
}
rm -f "$out"/source-*.done
for target in relay drain server; do image clean "$target"; done
server=clean
if [[ -n $plant ]]; then
  image planted server
  server=planted
  # The same binary twice would prove nothing.
  [[ $(podman image inspect --format '{{.RootFS.Layers}}' localhost/hopmail-cluster-server:planted) != \
    $(podman image inspect --format '{{.RootFS.Layers}}' localhost/hopmail-cluster-server:clean) ]] ||
    { say "the planted server is the same as the clean one" >&2 && exit 1; }
fi

say "filling the registry"
rm -rf "$out/registry" && mkdir -p "$out/registry"
registry=$(podman run -d --rm --label org.hopmail.cluster=registry --label "org.hopmail.cluster.checkout=$PWD" -p 127.0.0.1::5000 -v "./$out/registry:/var/lib/registry:z" "$machines")
trap 'podman rm -f -t 0 -i "$registry" >/dev/null' EXIT
at=$(podman port "$registry" 5000/tcp)
curl -fsS --retry 20 --retry-connrefused --retry-delay 1 --retry-all-errors -o /dev/null "http://$at/v2/"
push() { podman push -q --tls-verify=false "$1" "docker://$at/$2"; }
for controller in "${controllers[@]}"; do
  read -r name digest <<<"$controller"
  push "ghcr.io/fluxcd/${name%:*}@$digest" "fluxcd/$name"
done
for role in relay drain server; do
  variant=clean
  [[ $role != server ]] || variant=$server
  for version in "${versions[@]}"; do
    push "localhost/hopmail-cluster-$role:$variant" "hopmail/hopmail-$role:$version"
    # As the release's workflow packages them.
    helm package "charts/hopmail-$role" --version "$version" --app-version "$version" -d "$out/charts" >/dev/null
    helm push "$out/charts/hopmail-$role-$version.tgz" "oci://$at/hopmail/charts" --plain-http 2>/dev/null
  done
done
say "built from $(git rev-parse --short HEAD)$(git diff --quiet HEAD -- crates charts Cargo.lock || echo ' and what is not committed')${plant:+, with plant.patch}"
