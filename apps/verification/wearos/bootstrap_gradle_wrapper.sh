#!/usr/bin/env bash
# Generates the Gradle 8.7 wrapper (gradlew, gradlew.bat, gradle/wrapper/) for this Wear OS project with both
# checksums pinned. Needs a local Gradle >= 8.5 on PATH; Gradle 8.7 itself is then fetched over HTTPS by the
# wrapper and checked against DIST_SHA256 before it runs.
#
# The wrapper is generated in an empty scratch build, so the Android Gradle Plugin is not resolved here, and the
# files are copied next to this script only after the wrapper jar matches WRAPPER_JAR_SHA256.
#
# Checksums: https://services.gradle.org/distributions/gradle-8.7-bin.zip.sha256 and
# https://services.gradle.org/distributions/gradle-8.7-wrapper.jar.sha256 (read 2026-10-31).
set -euo pipefail

GRADLE_VERSION="8.7"
DIST_SHA256="544c35d6bd849ae8a5ed0bcea39ba677dc40f49df7d1835561582da2009b961d"
WRAPPER_JAR_SHA256="cb0da6751c2b753a16ac168bb354870ebb1e162e9083f116729cec9c781156b8"
MIN_MAJOR=8
MIN_MINOR=5

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"

refuse() {
  echo "BOOTSTRAP_REFUSED: $1" >&2
  exit 2
}

sha256_of() {
  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  elif command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    refuse "no shasum or sha256sum to check the wrapper jar"
  fi
}

command -v gradle >/dev/null 2>&1 || refuse "gradle not found on PATH (need >= ${MIN_MAJOR}.${MIN_MINOR})"
local_version="$(gradle --version 2>/dev/null | awk '/^Gradle [0-9]/ {print $2; exit}')"
[[ -n "$local_version" ]] || refuse "could not read the local gradle version"
IFS=. read -r major minor _ <<<"$local_version"
major="${major%%[!0-9]*}"
minor="${minor:-0}"
minor="${minor%%[!0-9]*}"
[[ -n "$major" && -n "$minor" ]] || refuse "unparsed local gradle version '$local_version'"
if (( major < MIN_MAJOR || (major == MIN_MAJOR && minor < MIN_MINOR) )); then
  refuse "local gradle $local_version is older than ${MIN_MAJOR}.${MIN_MINOR}"
fi

scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT
: >"$scratch/settings.gradle.kts"
wrapper_args=(wrapper --gradle-version "$GRADLE_VERSION" --distribution-type bin --gradle-distribution-sha256-sum "$DIST_SHA256")

# A scratch Gradle home: the user's init.d scripts and gradle.properties do not apply, and Gradle 8.7 is downloaded
# fresh, so the wrapper checks DIST_SHA256 instead of reusing an already-unpacked copy.
export GRADLE_USER_HOME="$scratch/gradle-home"
unset GRADLE_OPTS JAVA_OPTS

# Step 1 writes a wrapper with the local Gradle's jar; step 2 lets Gradle 8.7 regenerate its own 8.7 jar.
(cd "$scratch" && gradle --no-daemon --quiet "${wrapper_args[@]}") || refuse "local gradle could not generate the wrapper"
[[ -x "$scratch/gradlew" ]] || refuse "step 1 wrote no gradlew"
(cd "$scratch" && ./gradlew --no-daemon --quiet "${wrapper_args[@]}") || refuse "Gradle $GRADLE_VERSION could not regenerate the wrapper; check that JAVA_HOME is a JDK Gradle 8.7 supports"

jar="$scratch/gradle/wrapper/gradle-wrapper.jar"
props="$scratch/gradle/wrapper/gradle-wrapper.properties"
[[ -f "$jar" && ! -L "$jar" && -f "$props" ]] || refuse "wrapper files were not generated"
actual="$(sha256_of "$jar")"
[[ "$actual" == "$WRAPPER_JAR_SHA256" ]] || refuse "WRAPPER_JAR_SHA256_MISMATCH: got $actual"
grep -Fqx "distributionSha256Sum=$DIST_SHA256" "$props" || refuse "distributionSha256Sum not pinned in gradle-wrapper.properties"
grep -Fqx 'distributionUrl=https\://services.gradle.org/distributions/gradle-8.7-bin.zip' "$props" \
  || refuse "distributionUrl is not the HTTPS Gradle 8.7 bin distribution"

mkdir -p "$project_dir/gradle/wrapper"
cp "$scratch/gradlew" "$scratch/gradlew.bat" "$project_dir/"
cp "$jar" "$props" "$project_dir/gradle/wrapper/"
chmod 0755 "$project_dir/gradlew"
echo "BOOTSTRAP_OK: Gradle $GRADLE_VERSION wrapper written to $project_dir (jar sha256 $actual)"
