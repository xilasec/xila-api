<script>
	// Instance priority weights (admin): the defaults every project's findings
	// are ranked with, including "exploited first". Projects refine them.
	import { t } from '#lib/i18n.js';
	import PriorityWeights from '#lib/components/PriorityWeights.svelte';
</script>

<svelte:head><title>{$t('nav.priorityWeights')} · Xila</title></svelte:head>

<h1 class="text-2xl font-bold">{$t('nav.priorityWeights')}</h1>
<p class="text-sm text-base-content/60">{$t('settings.desc.priorityWeights')}</p>
<PriorityWeights />
