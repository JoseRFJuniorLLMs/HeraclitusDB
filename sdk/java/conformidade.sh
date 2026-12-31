#!/bin/sh
# Compila e corre o roteiro comum só com o JDK, sem Maven nem pacotes.
set -e
fora=$(mktemp -d)
trap 'rm -rf "$fora"' EXIT
find src -name '*.java' >"$fora/fontes"
javac --release 11 -Xlint:all -Werror -encoding UTF-8 -d "$fora/classes" @"$fora/fontes"
java -cp "$fora/classes" io.github.joserfjuniorllms.heraclitusdb.Conformidade
