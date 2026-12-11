#!/bin/sh

test_description='post-command hook'

. ./test-lib.sh

test_expect_success 'hook does not block git help' '
	git config help.autocorrect immediate &&
	git commit --allow-empty -m "a single log entry" &&
	mkdir -p .git/hooks &&
	write_script .git/hooks/post-command <<-EOF &&
		echo "\$*" | sed "s/ --git-pid=[0-9]*//" \
		>\$(git rev-parse --git-dir)/post-command.out
	EOF
	# intentional typo "logg" gets autocorrected to "log"
	git logg --format=%s --first-parent > actual &&
	test "log --format=%s --first-parent --exit_code=0" = "$(cat .git/post-command.out)" &&
	echo "a single log entry" >expect &&
	test_cmp expect actual
'

test_expect_success 'with no hook' '
	echo "first" > file &&
	git add file &&
	git commit -m "first"
'

test_expect_success 'with succeeding hook' '
	mkdir -p .git/hooks &&
	write_script .git/hooks/post-command <<-EOF &&
	echo "\$*" | sed "s/ --git-pid=[0-9]*//" \
		>\$(git rev-parse --git-dir)/post-command.out
	EOF
	echo "second" >> file &&
	git add file &&
	test "add file --exit_code=0" = "$(cat .git/post-command.out)"
'

for lock in true TRUE yes on 1 2 -1
do
	test_expect_success "COMMAND_HOOK_LOCK=$lock skips the hook" '
		rm -f .git/post-command.out &&
		COMMAND_HOOK_LOCK=$lock git add file &&
		test_path_is_missing .git/post-command.out
	'
done

for lock in false FALSE no off 0 ""
do
	test_expect_success "COMMAND_HOOK_LOCK=$lock runs the hook" '
		rm -f .git/post-command.out &&
		COMMAND_HOOK_LOCK=$lock git add file &&
		test_path_is_file .git/post-command.out
	'
done

test_expect_success 'with failing pre-command hook' '
	test_when_finished rm -f .git/hooks/pre-command &&
	write_script .git/hooks/pre-command <<-EOF &&
	exit 1
	EOF
	echo "third" >> file &&
	test_must_fail git add file &&
	test_path_is_missing "$(cat .git/post-command.out)"
'

write_order_hooks () {
	write_script .git/hooks/pre-command <<-EOF &&
	echo "pre \$1" >>"$PWD/order.log"
	if test "\$1" = git-vanish
	then
		rm -f "$PWD/bin/git-vanish"
	fi
	EOF
	write_script .git/hooks/post-command <<-EOF
	echo "post \$1" >>"$PWD/order.log"
	EOF
}

test_expect_success 'post-command runs for a dashed external command' '
	test_when_finished "rm -rf bin order.log .git/hooks/pre-command .git/hooks/post-command" &&
	test_config postCommand.strategy always &&
	write_order_hooks &&
	mkdir bin &&
	write_script bin/git-hello <<-\EOF &&
	echo hello
	EOF
	PATH="$PWD/bin:$PATH" git hello &&
	cat >expect <<-\EOF &&
	pre git-hello
	post git-hello
	EOF
	test_cmp expect order.log
'

test_expect_success 'post-command runs for a builtin that does not set up the repository' '
	test_when_finished "rm -f order.log .git/hooks/pre-command .git/hooks/post-command" &&
	test_config postCommand.strategy always &&
	write_order_hooks &&
	git version &&
	cat >expect <<-\EOF &&
	pre version
	post version
	EOF
	test_cmp expect order.log
'

test_expect_success 'post-command runs when a dashed external vanishes before alias fallback' '
	test_when_finished "rm -rf bin order.log .git/hooks/pre-command .git/hooks/post-command" &&
	test_config postCommand.strategy always &&
	test_config alias.vanish "rev-parse --git-dir" &&
	write_order_hooks &&
	mkdir bin &&
	write_script bin/git-vanish <<-\EOF &&
	echo vanish-script-ran
	EOF
	PATH="$PWD/bin:$PATH" git vanish >out &&
	test_grep ! vanish-script-ran out &&
	cat >expect <<-\EOF &&
	pre git-vanish
	post git-vanish
	pre rev-parse
	post rev-parse
	EOF
	test_cmp expect order.log
'

test_expect_success 'with post-index-change config' '
	mkdir -p internal-hooks &&
	write_script internal-hooks/post-command <<-EOF &&
	echo ran >post-command.out
	EOF
	write_script internal-hooks/post-index-change <<-EOF &&
	echo ran >post-index-change.out
	EOF

	# prevent writing of sentinel files to this directory.
	test_when_finished chmod 775 internal-hooks &&
	chmod a-w internal-hooks &&

	git config core.hooksPath internal-hooks &&

	# First, show expected behavior.
	echo ran >expect &&
	rm -f post-command.out post-index-change.out &&

	# rev-parse leaves index intact, but runs post-command.
	git rev-parse HEAD &&
	test_path_is_missing post-index-change.out &&
	test_cmp expect post-command.out &&
	rm -f post-command.out &&

	echo stuff >>file &&
	# add updates the index and runs post-command.
	git add file &&
	test_cmp expect post-index-change.out &&
	test_cmp expect post-command.out &&

	# Now, show configured behavior
	git config postCommand.strategy worktree-change &&

	# rev-parse leaves index intact and thus skips post-command.
	rm -f post-command.out post-index-change.out &&
	git rev-parse HEAD &&
	test_path_is_missing post-index-change.out &&
	test_path_is_missing post-command.out &&

	echo stuff >>file &&
	# add keeps the worktree the same, so does not run post-command.
	rm -f post-command.out post-index-change.out &&
	git add file &&
	test_cmp expect post-index-change.out &&
	test_path_is_missing post-command.out &&

	# add keeps the worktree the same, so does not run post-command.
	# and this should work through an alias.
	git config alias.addalias add &&
	rm -f post-command.out post-index-change.out &&
	echo more stuff >>file &&
	git addalias file &&
	test_cmp expect post-index-change.out &&
	test_path_is_missing post-command.out &&

	echo stuff >>file &&
	# reset --hard updates the worktree.
	# even through an alias
	git config alias.resetalias "reset --hard" &&
	rm -f post-command.out post-index-change.out &&
	git resetalias &&
	test_cmp expect post-index-change.out &&
	test_cmp expect post-command.out &&

	rm -f post-command.out &&
	test_must_fail git && # get help text
	test_path_is_missing post-command.out &&

	rm -f post-command.out &&
	git version &&
	test_path_is_missing post-command.out &&

	rm -f post-command.out &&
	test_must_fail git typo &&
	test_path_is_missing post-command.out
'

test_done
