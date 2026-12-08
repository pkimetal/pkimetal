#!/bin/bash

# Run with: bash update_go_base_image_test.sh
set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" &> /dev/null && pwd)
test_dir=$(mktemp -d)
trap 'rm -rf -- "$test_dir"' EXIT
cp "$SCRIPT_DIR/update_go_base_image.sh" "$test_dir/"
mkdir "$test_dir/bin"

cat > "$test_dir/bin/go" <<'EOF'
#!/bin/bash
printf 'go%s\n' "${TEST_GO_VERSION:-1.27.4}"
EOF

cat > "$test_dir/bin/curl" <<'EOF'
#!/bin/bash
set -eu
if [ "$TEST_CASE" = network-failure ]; then
	echo "mock registry unavailable" >&2
	exit 22
fi
if [ "$TEST_CASE" = malformed-response ]; then
	echo '{"message":"unexpected response"}'
	exit 0
fi
case "${@: -1}" in
	*library/golang/*)
		if [ "$TEST_CASE" = no-common ]; then
			echo '{"results":[],"next":null}'
		elif [ "$TEST_CASE" = coordinated-upgrade ]; then
			echo '{"results":[{"name":"1.27.4-alpine3.25"},{"name":"1.27.4-alpine3.26-rc1"},{"name":"1.27.40-alpine3.99"}],"next":null}'
		elif [ "$TEST_CASE" = runtime-behind ]; then
			echo '{"results":[{"name":"1.27.4-alpine3.25"},{"name":"1.27.4-alpine3.24"}],"next":null}'
		else
			printf '{"results":[{"name":"%s-alpine3.24"},{"name":"%s-alpine3.9"}],"next":null}\n' \
				"${TEST_GO_VERSION:-1.27.4}" "${TEST_GO_VERSION:-1.27.4}"
		fi
		;;
	*library/alpine/*)
		if [ "$TEST_CASE" = runtime-behind ]; then
			echo '{"results":[{"name":"3.24"}],"next":null}'
		else
			echo '{"results":[{"name":"3.25"},{"name":"3.26-rc1"},{"name":"edge"},{"name":"3.9"}],"next":"https://mock.invalid/alpine-page-2"}'
		fi
		;;
	https://mock.invalid/alpine-page-2)
		if [ "$TEST_CASE" = pagination-failure ]; then
			echo "mock next page unavailable" >&2
			exit 22
		fi
		echo '{"results":[{"name":"3.24"},{"name":"3.24.1"}],"next":null}'
		;;
	*) echo "Unexpected URL: ${*: -1}" >&2; exit 1 ;;
esac
EOF

cat > "$test_dir/bin/docker" <<'EOF'
#!/bin/bash
set -eu
echo "$4" >> "$TEST_DOCKER_CALLS"
if [[ "$4" == alpine:* ]]; then
	if [ "$TEST_CASE" = digest-failure ]; then
		echo "mock manifest unavailable" >&2
		exit 1
	fi
	if [ "$TEST_CASE" = invalid-digest ]; then
		echo null
	else
		printf 'sha256:%064d\n' 2
	fi
else
	printf 'sha256:%064d\n' 1
fi
EOF

chmod +x "$test_dir/bin/"*
export PATH="$test_dir/bin:$PATH"
export TEST_DOCKER_CALLS="$test_dir/docker-calls"

run_case() {
	export TEST_CASE="$1" TEST_GO_VERSION="$2"
	local expected_alpine="$3"
	{
		printf 'FROM docker.io/library/golang:1.27.4-alpine3.24@sha256:%064d AS build\n' 3
		printf 'RUN echo unchanged\n'
		printf 'FROM alpine:3.25@sha256:%064d AS runtime\n' 4
	} > "$test_dir/Dockerfile"
	cp "$test_dir/Dockerfile" "$test_dir/before"
	: > "$TEST_DOCKER_CALLS"
	if [ "$expected_alpine" = failure ]; then
		if bash "$test_dir/update_go_base_image.sh" > "$test_dir/log" 2>&1; then
			echo "FAIL: $TEST_CASE unexpectedly succeeded" >&2
			exit 1
		fi
		cmp "$test_dir/before" "$test_dir/Dockerfile"
		test -s "$test_dir/log"
	elif [ "$expected_alpine" = skipped ]; then
		bash "$test_dir/update_go_base_image.sh"
		cmp "$test_dir/before" "$test_dir/Dockerfile"
		test ! -s "$TEST_DOCKER_CALLS"
	else
		bash "$test_dir/update_go_base_image.sh"
		{
			printf 'FROM docker.io/library/golang:%s-alpine%s@sha256:%064d AS build\n' "$TEST_GO_VERSION" "$expected_alpine" 1
			printf 'RUN echo unchanged\n'
			printf 'FROM alpine:%s@sha256:%064d AS runtime\n' "$expected_alpine" 2
		} > "$test_dir/expected"
		cmp "$test_dir/expected" "$test_dir/Dockerfile"
		test "$(wc -l < "$TEST_DOCKER_CALLS")" = 2
		cp "$test_dir/Dockerfile" "$test_dir/before"
		bash "$test_dir/update_go_base_image.sh"
		cmp "$test_dir/before" "$test_dir/Dockerfile"
	fi
	echo "PASS: $TEST_CASE (Go $TEST_GO_VERSION)"
}

run_case alpine-ahead 1.27.4 3.24
run_case coordinated-upgrade 1.27.4 3.25
run_case runtime-behind 1.27.4 3.24
run_case go-patch-upgrade 1.27.5 3.24
run_case go-cap 1.28.0 skipped
run_case no-common 1.27.4 failure
run_case network-failure 1.27.4 failure
run_case pagination-failure 1.27.4 failure
run_case malformed-response 1.27.4 failure
run_case digest-failure 1.27.4 failure
run_case invalid-digest 1.27.4 failure
