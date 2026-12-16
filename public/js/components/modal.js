import { router } from '../router.js';

export function openModal(title, render) {
    const dialog = document.createElement('dialog');
    dialog.className = 'modal app-modal';
    dialog.setAttribute('aria-labelledby', 'app-modal-title');
    dialog.innerHTML = `
        <div class="app-modal-header">
            <h2 id="app-modal-title" class="app-modal-title"></h2>
            <button type="button" class="app-modal-close" data-action="close-modal" aria-label="Close">&times;</button>
        </div>
        <div class="app-modal-body"><div class="loading">Loading...</div></div>
    `;
    dialog.querySelector('.app-modal-title').textContent = title;
    document.body.appendChild(dialog);

    let dirty = false;

    dialog.addEventListener('click', (e) => {
        if (e.target.closest('[data-action="close-modal"]')) {
            e.preventDefault();
            dialog.close();
        } else if (e.target.closest('a[href^="/"]')) {
            dialog.close();
        }
    });

    dialog.addEventListener('close', () => {
        dialog.remove();
        if (dirty) router.navigate();
    });

    const modal = {
        body: dialog.querySelector('.app-modal-body'),
        done: () => { dirty = true; dialog.close(); },
        cancel: () => dialog.close(),
        changed: () => { dirty = true; },
        setTitle: (text) => { dialog.querySelector('.app-modal-title').textContent = text; },
    };

    dialog.showModal();
    return render(modal);
}
