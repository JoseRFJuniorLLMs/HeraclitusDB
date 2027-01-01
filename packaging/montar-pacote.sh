#!/usr/bin/env bash
# Monta o pacote de uma release a partir de programas já compilados.
#
#   montar-pacote.sh PASTA_DOS_PROGRAMAS VERSAO [""|-completa] SAIDA
#
# O mesmo commit e os mesmos programas dão o mesmo ficheiro, byte a byte.
set -euo pipefail
programas=$(realpath "${1:?pasta dos programas}")
versao=v${2#v}
edicao=${3-}
saida=$(realpath -m "${4:?pasta de saída}")
raiz=$(cd "$(dirname "$0")/.." && pwd)
data=${SOURCE_DATE_EPOCH:-$(git -C "$raiz" show -s --format=%ct HEAD)}
nome=heraclitus-$versao-linux-x86_64$edicao
trabalho=$(mktemp -d)
trap 'rm -rf -- "$trabalho"' EXIT
d=$trabalho/$nome

mkdir -p "$d/bin" "$d/docs" "$d/sbom" "$saida"
for p in heraclitus-server heraclitus heraclitus-verify heraclitus-auditor heraclitus-carontes heraclitus-intake \
  heraclitus-witness heraclitus-author heraclitus-delivery heraclitus-private heraclitus-qualifier; do
  install -m 0755 "$programas/$p" "$d/bin/$p"
done
cd "$raiz"
install -m 0755 packaging/instalar.sh "$d/"
cp packaging/heraclitus.toml packaging/systemd/heraclitusdb.service config.toml.example LICENSE GPL-EXCEPTION.md SECURITY.md Cargo.lock "$d/"
cp "docs/md/RELEASE_NOTES_$versao.md" "$d/RELEASE_NOTES.md"
cp -R docs/runbooks docs/qualification docs/security "$d/docs/"
"$d/bin/heraclitus-qualifier" runbooks --root "$d/docs/runbooks" >/dev/null
"$d/bin/heraclitus-qualifier" sbom --out "$d/sbom/bom.cdx.json" >/dev/null
cat >"$d/build-manifest.json" <<FIM
{
  "schema_version": 1,
  "release_version": "$versao",
  "edition": "$([ -n "$edicao" ] && echo completa || echo nucleo)",
  "git_commit": "$(git rev-parse HEAD)",
  "source_date_epoch": "$data",
  "build_profile": "release"
}
FIM
find "$d" -type d -exec chmod 0755 {} +
(cd "$d" && find . -type f ! -name SHA256SUMS -print0 | LC_ALL=C sort -z | xargs -0 sha256sum >SHA256SUMS)
chmod 0644 "$d/SHA256SUMS"
tar --sort=name --mtime="@$data" --owner=0 --group=0 --numeric-owner -C "$trabalho" -cf - "$nome" |
  gzip -n >"$saida/$nome.tar.gz"
(cd "$saida" && sha256sum "$nome.tar.gz" >"$nome.tar.gz.sha256")
echo "$saida/$nome.tar.gz"
