#!/usr/bin/env node

const { execFileSync } = require('node:child_process');
const fs = require('node:fs');

const pinningMessage = `ci: pin GitHub Actions to satisfy downstream policy

Microsoft Git inherits workflows that upstream maintains using symbolic
Action refs. Downstream organizational policy requires full commit IDs
instead, adding pin maintenance to this project's maintainers' workload.

Keep pins aligned with the original upstream Action refs in a fresh
downstream snapshot, independent of any earlier pinning commit.
`;

function git(...args) {
	return execFileSync('git', ['--no-pager', ...args], {
		encoding: 'utf8',
		stdio: ['ignore', 'pipe', 'pipe'],
		maxBuffer: 16 * 1024 * 1024
	}).trim();
}

const isSHA = value => /^[0-9a-f]{40}$/i.test(value);
const uses = /^( *-? *uses: *)(["']?)([\w./-]+)@([^ \t"'\r\n]+)\2([^\r\n]*)/gm;
const useLine = new RegExp(uses.source);

function readWorkflow(file) {
	const text = fs.readFileSync(file, 'utf8');
	const parts = text.split(/(^ *-? *uses:[^\r\n]*)/m);
	const matches = parts.map(part => part.match(useLine))
		.filter(use => use && !use[3].startsWith('./'));
	const actionRefs = matches.map(use => {
		const actionName = use[3];
		// A pinned line records the ref it tracks in its note
		const version = isSHA(use[4]) ?
			use[5].trim().replace(/^#\s*/, '').split(';')[0] :
			use[4];
		const actionRepo = actionName.split('/').slice(0, 2).join('/');
		return {
			use, actionName, version,
			pinKey: `${actionRepo}@${version}`
		};
	});
	return { file, text, parts, actionRefs };
}

function resolveActionSHA(actionName, version) {
	const actionRepo = actionName.split('/').slice(0, 2).join('/');
	const actionTagRef = `refs/tags/${version}`;
	const output = git('ls-remote', '--quiet',
		`https://github.com/${actionRepo}`,
		actionTagRef, `${actionTagRef}^{}`, `refs/heads/${version}`,
		'refs/heads/main', 'refs/heads/master');
	const actionRepoRefs = Object.fromEntries(output.split('\n')
		.map(line => line.split('\t').reverse()));
	const sha = actionRepoRefs[`${actionTagRef}^{}`] ||
		actionRepoRefs[actionTagRef] ||
		actionRepoRefs[`refs/heads/${version}`] ||
		actionRepoRefs['refs/heads/main'] ||
		actionRepoRefs['refs/heads/master'];
	if (!sha || !isSHA(sha))
		throw new Error('Cannot resolve Action ref: ' +
			`${actionName}@${version}`);
	return sha;
}

function substitute({ file, text, parts, actionRefs }, pins) {
	const replacements = new Map(actionRefs.map(actionRef => {
		const { use, version, pinKey } = actionRef;
		const [, prefix, quote, actionName, , suffix] = use;
		const sha = pins[pinKey];
		let note = suffix.trim().replace(/^#\s*/, '');
		if (note.startsWith(`${version}; `))
			note = note.slice(version.length + 2);
		else if (note === version || /^v?\d[\w.+-]*$/.test(note))
			note = '';
		const pinned = `${prefix}${quote}${actionName}@${sha}${quote}` +
			` # ${version}` + (note ? `; ${note}` : '');
		return [use[0], pinned];
	}));
	const updated = parts.map(part => replacements.get(part) ?? part)
		.join('');
	return updated === text ? null : [file, updated];
}

function resolveConflicts() {
	const diff = git('diff', '--cc', '--no-color', '--');
	const patch = diff
		// Turn the combined diff header into a plain diff header
		.replace(/^diff --cc (.*)$/gm, 'diff --git a/$1 b/$1')
		.replace(/\nindex .*\n/g, '\n') // simply drop `index` lines
		// Turn the combined hunk header into a reverse plain hunk header
		.replace(/^@@@ -\d+(?:,\d+) -(\d+(?:,\d+)) \+(\d+(?:,\d+)) @@@(.*)/gm,
			"@@ -$2 +$1 @@$3")
		.split(/((?:^|\n)diff --git .*\n--- .*\n\+\+\+ .*\n)/g)
		.map(
			(e, i) => i & 1 ? e : e
				// All lines in the hunks start with two marker columns for
				// combined diffs of two parents
				.split(/^(@@.*)/gm)
				.map(
					(e, i) => i & 1 ? e : e
					// split the hunks by the merge conflict markers
					.split(/^(\+\+[=<>]{7}(?: .*)?)$/m)
					.reduce(
						(a, e) => {
						switch (a.c++ % 6) {
							case 0:
								// outside of merge conflict markers
								a.o.push(
									e.replace(/\n( -|- ).*/g, '') // the pre-image outside the conflicts were replaced already
										.replace(/^[ +]{2}/gm, " ")
								)
								break
							case 1: case 3: case 5:
								// merge conflict marker
								a.o.push(e.replace(/^\+\+/gm, "-"))
								break
							case 2:
								// between conflict markers: "ours"
								a.o.push(
									e.replace(/^ \+/gm, " ")
										.replace(
											 /^ ((\s*(?:-\s+)?uses: )([^@]+)@([0-9a-f]{40,64} # )?(v\d+|main|master))$/gm,
											 (_, line, uses, name, sha, version) =>
												 `-${line}\n+${uses}${name}@${resolveActionSHA(name, version)} # ${version}`
										)
								)
								a.pre = e.replace(/^ \+/gm, " ").replace(/^ ((\s*(?:-\s+)?uses: )([^@]+)).*$/gm, "$1@something")
								break
							default:
								// between conflict markers: "theirs"
								a.post = e.replace(/^\+ /gm, " ").replace(/^ ((\s*(?:-\s+)?uses: )([^@]+)).*$/gm, "$1@something")
								if (a.pre !== a.post) throw new Error(`Unexpected difference:\n${a.pre}\n===\n${a.post}`)
								a.o.push(e.replace(/^\+ /gm, "-"))
								break
							}
							return a
						}, { o: [], c: 0 }
					).o.join("")
				).join("")
				// drop empty hunks
				.split(/^(?=@@)/gm)
				.filter(e => !/^@.*\n( .*\n)*$/.test(e))
				.join("")
		).join("")
		  .replace(/[^\n]$/, "$&\n")
	execFileSync('git', ['apply', '-'], {
		input: patch, stdio: ['pipe', 'pipe', 'pipe']
	});
}

try {
	process.chdir(git('rev-parse', '--show-toplevel'));
	if (git('status', '--porcelain', '--untracked-files=no',
		'--', '.github/workflows')) {
		if (git('ls-files', '-u')) {
			resolveConflicts()
			console.log(git('commit', '--no-edit', '-a', '--'))
			process.exit(0)
		}
		throw new Error('Workflow files have uncommitted changes');
	}
	const files = git('ls-files', '-z', '--', '.github/workflows')
		.split('\0').filter(file => /\.ya?ml$/.test(file));
	const workflows = files.map(readWorkflow);
	const actionRefs = workflows.flatMap(workflow => workflow.actionRefs);
	const uniquePins = new Map(actionRefs.map(actionRef =>
		[actionRef.pinKey, actionRef]));
	const pins = Object.fromEntries([...uniquePins.values()].map(
		({ pinKey, actionName, version }) =>
			[pinKey, resolveActionSHA(actionName, version)]));
	const changed = workflows.map(workflow => substitute(workflow, pins))
		.filter(Boolean);
	if (changed.length) {
		const message = git('rev-parse', '--git-path',
			'COMMIT_EDITMSG');
		fs.writeFileSync(message, pinningMessage);
		for (const [file, text] of changed)
			fs.writeFileSync(file, text);
		console.log(git('commit', '--signoff', '-F', message,
			'--', ...changed.map(([file]) => file)));
	} else {
		console.log('Action pins are up to date.');
	}
} catch (error) {
	console.error(`error: ${error.message}`);
	process.exitCode = 1;
}
