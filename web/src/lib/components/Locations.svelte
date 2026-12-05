<script>
	// Where a change applies (fixplan Change.locations): each location's asset
	// (an image, a host, a cloud resource; none = the project's repository), the
	// file there, the findings it closes, and the workloads running an image.
	// compact is a short list for a table cell; otherwise a table.
	import { t } from '#lib/i18n.js';

	/** @type {{ locations?: any[], repoUrl?: string, compact?: boolean, showProject?: boolean, max?: number }} */
	let { locations = [], repoUrl = '', compact = false, showProject = false, max = 2 } = $props();

	/** @param {string} url "https://github.com/acme/api.git" → "acme/api" */
	function repoName(url) {
		const m = /^(?:[a-z+]+:\/\/)?(?:[^@/]+@)?[^/:]+[/:](.+?)(?:\.git)?\/?$/i.exec(url ?? '');
		return m ? m[1] : url ?? '';
	}

	/** @param {string} url */
	const linkable = (url) => /^https?:\/\//i.test(url ?? '');

	/** @param {any} l */
	const repoOf = (l) => l.repo_url || repoUrl;

	/** @param {any} l the asset's short name: a resource path's last segment (a workload's kind and name) */
	function short(l) {
		if (!l.asset) return repoName(repoOf(l)) || $t('fixplan.thisProject');
		const parts = String(l.asset).split('/').filter(Boolean);
		if (parts.length < 2) return l.asset;
		return l.asset_type === 'kubernetes' ? parts.slice(-2).join('/') : parts[parts.length - 1];
	}

	/** @param {any} l the file, unless it only repeats the asset (a cloud finding's resource name) */
	const file = (l) => (l.file_path && l.file_path !== l.asset ? l.file_path : '');

	/** @param {any} l */
	function full(l) {
		const where = l.asset || repoOf(l) || $t('fixplan.thisProject');
		return [showProject && l.project_name, where, file(l)].filter(Boolean).join(' · ');
	}

	/** @param {any} l */
	const kind = (l) => (l.asset_type ? $t(/** @type {any} */ (`enum.asset.${l.asset_type}`)) : $t('fixplan.repository'));
</script>

{#if compact}
	<div class="flex flex-col gap-0.5 text-xs max-w-xs">
		{#each locations.slice(0, max) as l, i (i)}
			<span class="truncate" title={full(l)}>
				{#if showProject && l.project_name}<span class="text-base-content/60">{l.project_name} · </span>{/if}
				<span class="font-medium">{short(l)}</span>
				{#if file(l)}<span class="font-mono text-base-content/50"> · {file(l)}</span>{/if}
				{#if l.running_in?.length}<span class="badge badge-outline badge-xs ml-1">{$t('fixplan.runningCount', { count: l.running_in.length })}</span>{/if}
			</span>
		{/each}
		{#if locations.length > max}<span class="text-base-content/50">{$t('fixplan.moreLocations', { count: locations.length - max })}</span>{/if}
	</div>
{:else if locations.length}
	<div class="overflow-x-auto">
		<table class="table table-xs">
			<thead>
				<tr>
					{#if showProject}<th>{$t('findings.colProject')}</th>{/if}
					<th>{$t('fixplan.colWhere')}</th><th>{$t('fixplan.colFile')}</th><th>{$t('fixplan.colCloses')}</th><th>{$t('fixplan.colRunningIn')}</th>
				</tr>
			</thead>
			<tbody>
				{#each locations as l, i (i)}
					<tr>
						{#if showProject}<td class="text-xs whitespace-nowrap"><a class="link" href={`/projects/${l.project_id}`}>{l.project_name}</a></td>{/if}
						<td class="text-xs">
							<span class="badge badge-ghost badge-xs mr-1">{kind(l)}</span>
							{#if l.asset}
								<span class="font-mono break-all">{l.asset}</span>
							{:else if linkable(repoOf(l))}
								<a class="link font-mono break-all" href={repoOf(l)} target="_blank" rel="noopener noreferrer">{repoName(repoOf(l))}</a>
							{:else}
								<span class="font-mono break-all">{repoOf(l) || $t('fixplan.thisProject')}</span>
							{/if}
						</td>
						<td class="text-xs font-mono break-all">{file(l) || '—'}</td>
						<td class="text-xs whitespace-nowrap">{$t('triage.findingsCount', { count: l.findings })}</td>
						<td class="text-xs">
							{#each l.running_in ?? [] as w (w)}<code class="block break-all">{w}</code>{:else}<span class="text-base-content/40">—</span>{/each}
						</td>
					</tr>
				{/each}
			</tbody>
		</table>
	</div>
{/if}
