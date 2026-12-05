// Full text of truncated names: when the pointer rests on text that doesn't
// fit (an ellipsis, a clamped line, a clipped cell), its full text becomes the
// element's tooltip. One listener for the whole app, so every truncated name
// gets it without each page wiring it up; an explicit title stays as it is.

/** How far up from the pointer's element to look for the clipping box. */
const DEPTH = 3;

/** @param {Element} el */
function clipped(el) {
	if (!(el instanceof HTMLElement)) return false;
	return el.scrollWidth > el.clientWidth + 1 || el.scrollHeight > el.clientHeight + 1;
}

/** @param {HTMLElement} el */
function clips(el) {
	const s = getComputedStyle(el);
	return s.textOverflow === 'ellipsis' || s.overflowX !== 'visible' || s.webkitLineClamp !== 'none';
}

/** @param {MouseEvent} e */
function onOver(e) {
	let el = /** @type {Element | null} */ (e.target);
	for (let i = 0; el && i < DEPTH; i++, el = el.parentElement) {
		if (!(el instanceof HTMLElement)) continue;
		// A title someone wrote is theirs; one this module set follows the text.
		if (el.hasAttribute('title') && el.dataset.fulltext !== '1') return;
		if (!clipped(el) || !clips(el)) continue;
		const text = (el.innerText || el.textContent || '').trim();
		if (text) {
			el.title = text;
			el.dataset.fulltext = '1';
		}
		return;
	}
}

/**
 * Installs the listener on root; returns the uninstaller.
 * @param {Document | HTMLElement} root
 */
export function installFullText(root = document) {
	root.addEventListener('mouseover', /** @type {EventListener} */ (onOver), { passive: true });
	return () => root.removeEventListener('mouseover', /** @type {EventListener} */ (onOver));
}
