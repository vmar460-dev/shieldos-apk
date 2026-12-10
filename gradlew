#!/bin/sh
#
# Gradle wrapper script for POSIX systems.
# Generated for HermesVoice — Gradle 8.4
#

# Resolve the real location of this script (follow symlinks)
PRG="$0"
while [ -h "$PRG" ]; do
    ls=$(ls -ld "$PRG")
    link=$(expr "$ls" : '.*-> \(.*\)$')
    if expr "$link" : '/.*' > /dev/null; then
        PRG="$link"
    else
        PRG="$(dirname "$PRG")/$link"
    fi
done
SAVED="$(pwd)"
cd "$(dirname "$PRG")" > /dev/null
APP_HOME="$(pwd -P)"
cd "$SAVED" > /dev/null
APP_BASE_NAME="$(basename "$0")"

CLASSPATH="$APP_HOME/gradle/wrapper/gradle-wrapper.jar"

# Locate java
if [ -n "$JAVA_HOME" ]; then
    JAVACMD="$JAVA_HOME/bin/java"
    if [ ! -x "$JAVACMD" ]; then
        echo "ERROR: JAVA_HOME is set to an invalid directory: $JAVA_HOME" >&2
        exit 1
    fi
else
    JAVACMD="java"
    if ! command -v java > /dev/null 2>&1; then
        echo "ERROR: No 'java' found. Set JAVA_HOME or add java to PATH." >&2
        exit 1
    fi
fi

# Raise file-descriptor limit if possible
MAX_FD=$(ulimit -H -n 2>/dev/null || echo "")
if [ -n "$MAX_FD" ]; then
    ulimit -n "$MAX_FD" 2>/dev/null || true
fi

exec "$JAVACMD" \
    -Xmx64m -Xms64m \
    ${JAVA_OPTS:-} \
    ${GRADLE_OPTS:-} \
    "-Dorg.gradle.appname=$APP_BASE_NAME" \
    -classpath "$CLASSPATH" \
    org.gradle.wrapper.GradleWrapperMain \
    "$@"
