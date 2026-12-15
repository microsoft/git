#!/bin/sh

test_description='sparse-checkout changes only the index under a VFS

A virtual file system owns the working tree. With cone mode and
index.sparse set to true, "git sparse-checkout reapply" must change only
the index. It must not check out or remove files, also when it expands a
sparse directory whose files the virtual file system reports as modified
or deleted.'

GIT_TEST_SPLIT_INDEX=0
GIT_TEST_SPARSE_INDEX=

. ./test-lib.sh

# Write the cone-mode patterns for the directories "$2"... to the
# sparse-checkout file of repository "$1".
write_cone () {
	repo=$1 &&
	shift &&
	printf "/*\n!/*/\n" >"$repo/.git/info/sparse-checkout" &&
	for d in "$@"
	do
		printf "/%s/\n" "$d" >>"$repo/.git/info/sparse-checkout" ||
		return 1
	done
}

# Create repository "$1" with the cone "in" and a sparse index, in which
# "out/" and "out2/" are sparse directories.
create_repo () {
	git init "$1" &&
	(
		cd "$1" &&
		mkdir -p in out out2/deep &&
		for f in r in/a out/f1 out/f2 out2/deep/g1 out2/deep/g2
		do
			echo "$f" >$f || return 1
		done &&
		git add . &&
		git commit -m init &&
		git sparse-checkout set in &&
		git config index.sparse true
	)
}

# Enable a virtual file system in repository "$1". The hook reports the
# paths in .git/vfs-paths, one per line. A virtual file system shows all
# files in the working tree, so put the out-of-cone files back on disk.
enable_vfs () {
	write_script "$1/.git/hooks/virtualfilesystem" <<-\EOF &&
	tr "\n" "\0" <.git/vfs-paths
	EOF
	printf "r\nin/a\n" >"$1/.git/vfs-paths" &&
	(
		cd "$1" &&
		mkdir -p out out2/deep &&
		for f in out/f1 out/f2 out2/deep/g1 out2/deep/g2
		do
			echo "$f" >$f || return 1
		done
	) &&
	git -C "$1" config core.virtualfilesystem \
		.git/hooks/virtualfilesystem &&
	git -C "$1" sparse-checkout reapply &&
	git -C "$1" ls-files -t --sparse >actual &&
	cat >expect <<-\EOF &&
	H in/a
	S out/
	S out2/
	H r
	EOF
	test_cmp expect actual
}

# Write a list of the files and directories in the working tree of
# repository "$1", with the contents of the files, to "$2".
snapshot_worktree () {
	(
		cd "$1" &&
		find . -path ./.git -prune -o -print | sort |
		while read -r f
		do
			if test -f "$f"
			then
				echo "$f $(git hash-object "$f")"
			else
				echo "$f"
			fi || return 1
		done
	) >"$2"
}

test_expect_success 'widen keeps a deleted file deleted' '
	create_repo deleted &&
	enable_vfs deleted &&
	rm deleted/out/f1 &&
	echo out/f1 >>deleted/.git/vfs-paths &&

	write_cone deleted in out &&
	git -C deleted sparse-checkout reapply &&

	test_path_is_missing deleted/out/f1 &&
	git -C deleted ls-files -t --sparse >actual &&
	cat >expect <<-\EOF &&
	H in/a
	H out/f1
	S out/f2
	S out2/
	H r
	EOF
	test_cmp expect actual &&
	git -C deleted status --porcelain --untracked-files=no >actual &&
	echo " D out/f1" >expect &&
	test_cmp expect actual
'

test_expect_success 'widen keeps the content of a modified file' '
	create_repo modified &&
	enable_vfs modified &&
	echo changed >modified/out/f2 &&
	echo out/f2 >>modified/.git/vfs-paths &&

	write_cone modified in out &&
	git -C modified sparse-checkout reapply 2>err &&

	test_must_be_empty err &&
	echo changed >expect &&
	test_cmp expect modified/out/f2 &&
	git -C modified status --porcelain --untracked-files=no >actual &&
	echo " M out/f2" >expect &&
	test_cmp expect actual
'

test_expect_success 'reapply does not change the working tree' '
	create_repo nochange &&
	enable_vfs nochange &&
	rm nochange/out/f1 &&
	echo changed >nochange/out2/deep/g2 &&
	printf "out/f1\nout2/deep/g2\n" >>nochange/.git/vfs-paths &&
	snapshot_worktree nochange before &&

	write_cone nochange in out out2 &&
	git -C nochange sparse-checkout reapply &&

	snapshot_worktree nochange after &&
	test_cmp before after &&
	git -C nochange ls-files -t --sparse >actual &&
	cat >expect <<-\EOF &&
	H in/a
	H out/f1
	S out/f2
	S out2/deep/g1
	H out2/deep/g2
	H r
	EOF
	test_cmp expect actual
'

test_expect_success 'add and disable keep deleted files deleted' '
	create_repo callers &&
	enable_vfs callers &&
	rm callers/out/f1 callers/out2/deep/g1 &&
	printf "out/f1\nout2/deep/g1\n" >>callers/.git/vfs-paths &&
	snapshot_worktree callers before &&

	git -C callers sparse-checkout add out &&
	test_path_is_missing callers/out/f1 &&
	git -C callers sparse-checkout disable &&
	test_path_is_missing callers/out2/deep/g1 &&

	snapshot_worktree callers after &&
	test_cmp before after &&
	git -C callers status --porcelain --untracked-files=no >actual &&
	cat >expect <<-\EOF &&
	 D out/f1
	 D out2/deep/g1
	EOF
	test_cmp expect actual
'

# Narrow the cone after a widen, while the virtual file system reports
# a modified file in the directory that leaves the cone. The file keeps
# its content, its entry stays without the skip-worktree bit, and its
# directory does not collapse.
test_expect_success 'narrow keeps a modified file' '
	create_repo narrow-mod &&
	enable_vfs narrow-mod &&
	write_cone narrow-mod in out &&
	git -C narrow-mod sparse-checkout reapply &&
	echo changed >narrow-mod/out/f2 &&
	echo out/f2 >>narrow-mod/.git/vfs-paths &&
	snapshot_worktree narrow-mod before &&

	write_cone narrow-mod in &&
	git -C narrow-mod sparse-checkout reapply 2>err &&

	test_must_be_empty err &&
	snapshot_worktree narrow-mod after &&
	test_cmp before after &&
	git -C narrow-mod ls-files -t --sparse >actual &&
	cat >expect <<-\EOF &&
	H in/a
	S out/f1
	H out/f2
	S out2/
	H r
	EOF
	test_cmp expect actual &&
	git -C narrow-mod status --porcelain --untracked-files=no >actual &&
	echo " M out/f2" >expect &&
	test_cmp expect actual
'

test_expect_success 'narrow with set keeps a deleted file deleted' '
	create_repo narrow-del &&
	enable_vfs narrow-del &&
	git -C narrow-del sparse-checkout set in out &&
	rm narrow-del/out/f1 &&
	echo out/f1 >>narrow-del/.git/vfs-paths &&
	snapshot_worktree narrow-del before &&

	git -C narrow-del sparse-checkout set in &&

	snapshot_worktree narrow-del after &&
	test_cmp before after &&
	git -C narrow-del ls-files -t --sparse >actual &&
	cat >expect <<-\EOF &&
	H in/a
	H out/f1
	S out/f2
	S out2/
	H r
	EOF
	test_cmp expect actual &&
	git -C narrow-del status --porcelain --untracked-files=no >actual &&
	echo " D out/f1" >expect &&
	test_cmp expect actual
'

test_expect_success 'init does not change the working tree' '
	create_repo init &&
	enable_vfs init &&
	rm init/out/f1 &&
	echo changed >init/out2/deep/g2 &&
	printf "out/f1\nout2/deep/g2\n" >>init/.git/vfs-paths &&
	snapshot_worktree init before &&

	git -C init sparse-checkout init --cone &&

	snapshot_worktree init after &&
	test_cmp before after
'

test_expect_success 'set --sparse-index keeps a deleted file deleted' '
	create_repo set-sparse &&
	enable_vfs set-sparse &&
	rm set-sparse/out/f1 &&
	echo out/f1 >>set-sparse/.git/vfs-paths &&
	snapshot_worktree set-sparse before &&

	git -C set-sparse sparse-checkout set --sparse-index in out &&

	snapshot_worktree set-sparse after &&
	test_cmp before after &&
	git -C set-sparse status --porcelain --untracked-files=no >actual &&
	echo " D out/f1" >expect &&
	test_cmp expect actual
'

# These commands would turn off the sparse index or cone mode while the
# index still has sparse directories. Under a virtual file system, they
# refuse and change nothing.
test_expect_success 'set --no-sparse-index refuses' '
	create_repo set-no-sparse &&
	enable_vfs set-no-sparse &&
	rm set-no-sparse/out/f1 &&
	echo out/f1 >>set-no-sparse/.git/vfs-paths &&
	cp set-no-sparse/.git/info/sparse-checkout cone-before &&

	test_must_fail git -C set-no-sparse \
		sparse-checkout set --no-sparse-index in out 2>err &&

	test_grep "cannot turn off the sparse index or cone mode" err &&
	test_path_is_missing set-no-sparse/out/f1 &&
	test_cmp cone-before set-no-sparse/.git/info/sparse-checkout &&
	test_cmp_config -C set-no-sparse true index.sparse &&
	git -C set-no-sparse ls-files --sparse >actual &&
	test_grep "^out/$" actual
'

test_expect_success 'reapply --no-sparse-index refuses' '
	create_repo reapply-no-sparse &&
	enable_vfs reapply-no-sparse &&
	rm reapply-no-sparse/out/f1 &&
	echo out/f1 >>reapply-no-sparse/.git/vfs-paths &&

	write_cone reapply-no-sparse in out &&
	test_must_fail git -C reapply-no-sparse \
		sparse-checkout reapply --no-sparse-index 2>err &&

	test_grep "cannot turn off the sparse index or cone mode" err &&
	test_path_is_missing reapply-no-sparse/out/f1 &&
	test_cmp_config -C reapply-no-sparse true index.sparse
'

test_expect_success 'set --no-cone refuses' '
	create_repo set-no-cone &&
	enable_vfs set-no-cone &&
	rm set-no-cone/out/f1 &&
	echo out/f1 >>set-no-cone/.git/vfs-paths &&

	test_must_fail git -C set-no-cone sparse-checkout set --no-cone \
		"/*" "!/*/" "/in/" "/out/" 2>err &&

	test_grep "cannot turn off the sparse index or cone mode" err &&
	test_path_is_missing set-no-cone/out/f1 &&
	test_cmp_config -C set-no-cone true core.sparseCheckoutCone
'

test_expect_success 'reapply --no-sparse-index after a full widen' '
	create_repo leave &&
	enable_vfs leave &&
	rm leave/out/f1 &&
	echo out/f1 >>leave/.git/vfs-paths &&

	git -C leave sparse-checkout set in out out2 &&
	git -C leave sparse-checkout reapply --no-sparse-index &&

	test_path_is_missing leave/out/f1 &&
	test_cmp_config -C leave false index.sparse &&
	git -C leave status --porcelain --untracked-files=no >actual &&
	echo " D out/f1" >expect &&
	test_cmp expect actual
'

test_expect_success 'widen with index.sparse unset keeps a deleted file' '
	create_repo unset &&
	enable_vfs unset &&
	rm unset/out/f1 &&
	echo out/f1 >>unset/.git/vfs-paths &&
	git -C unset config --unset index.sparse &&

	write_cone unset in out &&
	git -C unset sparse-checkout reapply &&

	test_path_is_missing unset/out/f1 &&
	git -C unset status --porcelain --untracked-files=no >actual &&
	echo " D out/f1" >expect &&
	test_cmp expect actual
'

test_expect_success 'without a virtual file system, widen checks out files' '
	create_repo novfs &&
	git -C novfs sparse-checkout reapply &&
	test_path_is_missing novfs/out &&

	write_cone novfs in out &&
	git -C novfs sparse-checkout reapply &&

	echo out/f1 >expect &&
	test_cmp expect novfs/out/f1 &&
	echo out/f2 >expect &&
	test_cmp expect novfs/out/f2 &&
	git -C novfs ls-files -t --sparse >actual &&
	cat >expect <<-\EOF &&
	H in/a
	H out/f1
	H out/f2
	S out2/
	H r
	EOF
	test_cmp expect actual
'

test_done
