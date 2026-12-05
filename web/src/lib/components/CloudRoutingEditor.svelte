<script>
	// A project's cloud routing (instance admin): when on, the project's split
	// scans (an organization-wide Security Command Center export) file each
	// finding in the project owning its resource: by asset key (the image or
	// machine a project scans), else by a route for the resource's cloud
	// project or folder; the rest stays here.
	import { api, errorMessage } from '#lib/api.js';
	import { notify } from '#lib/stores.js';
	import { t } from '#lib/i18n.js';
	import Field from '#lib/components/Field.svelte';
	import State from '#lib/components/State.svelte';

	/** @type {{ projectId: string }} */
	let { projectId } = $props();

	let loading = $state(true);
	let error = $state('');
	let busy = $state(false);
	let enabled = $state(false);
	let routes = $state(/** @type {any[]} */ ([]));
	let projects = $state(/** @type {any[]} */ ([]));
	let form = $state({ kind: 'gcp_project', value: '', project_id: '' });

	const projectName = $derived(Object.fromEntries(projects.map((p) => [p.id, p.name])));

	async function load() {
		loading = true;
		error = '';
		try {
			const [r, ps] = await Promise.all([api.cloudRouting(projectId), api.listProjects()]);
			enabled = r.enabled;
			routes = r.routes ?? [];
			projects = ps.filter((/** @type {any} */ p) => p.id !== projectId);
		} catch (err) {
			error = errorMessage(err);
		} finally {
			loading = false;
		}
	}

	async function toggle() {
		busy = true;
		try {
			const r = await api.setCloudRouting(projectId, !enabled);
			enabled = r.enabled;
		} catch (err) {
			notify(errorMessage(err));
		} finally {
			busy = false;
		}
	}

	/** @param {SubmitEvent} e */
	async function addRoute(e) {
		e.preventDefault();
		busy = true;
		try {
			await api.createCloudRoute(projectId, form);
			form = { kind: form.kind, value: '', project_id: '' };
			await load();
		} catch (err) {
			notify(errorMessage(err));
		} finally {
			busy = false;
		}
	}

	/** @param {string} routeId */
	async function removeRoute(routeId) {
		busy = true;
		try {
			await api.deleteCloudRoute(projectId, routeId);
			routes = routes.filter((r) => r.id !== routeId);
		} catch (err) {
			notify(errorMessage(err));
		} finally {
			busy = false;
		}
	}

	$effect(() => {
		if (projectId) load();
	});
</script>

<div class="bg-base-100 rounded-box shadow-sm p-4 max-w-3xl flex flex-col gap-4">
	<p class="text-sm text-base-content/70">{$t('cloudRouting.intro')}</p>
	<State {loading} {error} />
	{#if !loading && !error}
		<label class="label cursor-pointer justify-start gap-3">
			<input type="checkbox" class="toggle toggle-primary" checked={enabled} disabled={busy} onchange={toggle} />
			<span>{$t('cloudRouting.enabled')}</span>
		</label>

		<section>
			<h4 class="font-semibold mb-2">{$t('cloudRouting.routes')}</h4>
			<p class="text-xs text-base-content/60 mb-2">{$t('cloudRouting.routesHint')}</p>
			{#if routes.length === 0}
				<p class="text-sm text-base-content/50">{$t('cloudRouting.noRoutes')}</p>
			{:else}
				<table class="table table-sm">
					<thead><tr><th>{$t('cloudRouting.kind')}</th><th>{$t('cloudRouting.value')}</th><th>{$t('cloudRouting.target')}</th><th></th></tr></thead>
					<tbody>
						{#each routes as r (r.id)}
							<tr>
								<td>{$t(r.kind === 'gcp_folder' ? 'cloudRouting.kind.gcp_folder' : 'cloudRouting.kind.gcp_project')}</td>
								<td class="font-mono text-xs">{r.value}</td>
								<td>{projectName[r.project_id] ?? r.project_id}</td>
								<td class="text-right">
									<button class="btn btn-ghost btn-xs" disabled={busy} onclick={() => removeRoute(r.id)}>{$t('common.remove')}</button>
								</td>
							</tr>
						{/each}
					</tbody>
				</table>
			{/if}
		</section>

		<form class="flex flex-wrap items-end gap-2" onsubmit={addRoute}>
			<Field label={$t('cloudRouting.kind')}>
				<select class="select select-bordered select-sm" bind:value={form.kind}>
					<option value="gcp_project">{$t('cloudRouting.kind.gcp_project')}</option>
					<option value="gcp_folder">{$t('cloudRouting.kind.gcp_folder')}</option>
				</select>
			</Field>
			<Field label={$t('cloudRouting.value')}>
				<input class="input input-bordered input-sm" required bind:value={form.value} placeholder={form.kind === 'gcp_project' ? 'my-gcp-project' : 'Platform'} />
			</Field>
			<Field label={$t('cloudRouting.target')}>
				<select class="select select-bordered select-sm" required bind:value={form.project_id}>
					<option value="" disabled>{$t('cloudRouting.pickProject')}</option>
					{#each projects as p (p.id)}
						<option value={p.id}>{p.name}</option>
					{/each}
				</select>
			</Field>
			<button class="btn btn-primary btn-sm" disabled={busy}>{$t('cloudRouting.add')}</button>
		</form>
	{/if}
</div>
