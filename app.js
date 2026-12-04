const STORAGE_KEY = 'local_vault_data_v1';
const PBKDF2_ITERATIONS = 600000;

let cryptoKey = null;
let vaultSalt = null;
let vaultEntries = [];

const authScreen = document.getElementById('auth-screen');
const vaultScreen = document.getElementById('vault-screen');
const authTitle = document.getElementById('auth-title');
const authSubtitle = document.getElementById('auth-subtitle');
const authBtn = document.getElementById('auth-btn');
const authForm = document.getElementById('auth-form');
const masterPassInput = document.getElementById('master-password');
const authError = document.getElementById('auth-error');
const resetVaultBtn = document.getElementById('reset-vault-btn');
const importInitInput = document.getElementById('import-init');

const addForm = document.getElementById('add-form');
const entrySiteInput = document.getElementById('entry-site');
const entryUserInput = document.getElementById('entry-user');
const entryPassInput = document.getElementById('entry-pass');
const genPassBtn = document.getElementById('gen-pass-btn');
const searchInput = document.getElementById('search-input');
const entriesList = document.getElementById('entries-list');
const exportBtn = document.getElementById('export-btn');
const importVaultInput = document.getElementById('import-vault');
const lockBtn = document.getElementById('lock-btn');

const bufToBase64 = buf => btoa(String.fromCharCode(...new Uint8Array(buf)));
const base64ToBuf = b64 => Uint8Array.from(atob(b64), c => c.charCodeAt(0));

async function deriveKey(password, salt) {
    const enc = new TextEncoder();
    const keyMaterial = await crypto.subtle.importKey(
        'raw',
        enc.encode(password),
        'PBKDF2',
        false,
        ['deriveKey']
    );
    return crypto.subtle.deriveKey(
        {
            name: 'PBKDF2',
            salt: salt,
            iterations: PBKDF2_ITERATIONS,
            hash: 'SHA-256'
        },
        keyMaterial,
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt', 'decrypt']
    );
}

async function encryptData(text, key) {
    const enc = new TextEncoder();
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ciphertext = await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: iv },
        key,
        enc.encode(text)
    );
    return {
        iv: bufToBase64(iv),
        data: bufToBase64(ciphertext)
    };
}

async function decryptData(encryptedObj, key) {
    const dec = new TextDecoder();
    const iv = base64ToBuf(encryptedObj.iv);
    const data = base64ToBuf(encryptedObj.data);
    const decrypted = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: iv },
        key,
        data
    );
    return dec.decode(decrypted);
}

function initAuthUI() {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) {
        authTitle.textContent = 'Crear Bóveda';
        authSubtitle.textContent = 'Define una contraseña maestra. Si la olvidas, no podrás recuperar tus datos.';
        authBtn.textContent = 'Crear Bóveda';
        resetVaultBtn.style.display = 'none';
    } else {
        authTitle.textContent = 'Bóveda Local';
        authSubtitle.textContent = 'Ingresa tu contraseña maestra para desbloquear.';
        authBtn.textContent = 'Desbloquear';
        resetVaultBtn.style.display = 'inline-block';
    }
}

async function saveVaultToStorage() {
    const verifier = await encryptData('VALID_VAULT_TOKEN', cryptoKey);
    const encryptedEntries = await Promise.all(
        vaultEntries.map(async entry => ({
            id: entry.id,
            payload: await encryptData(JSON.stringify({
                site: entry.site,
                user: entry.user,
                pass: entry.pass
            }), cryptoKey)
        }))
    );

    const vaultObject = {
        salt: bufToBase64(vaultSalt),
        verifier: verifier,
        entries: encryptedEntries
    };

    localStorage.setItem(STORAGE_KEY, JSON.stringify(vaultObject));
}

authForm.addEventListener('submit', async e => {
    e.preventDefault();
    authError.textContent = '';
    const password = masterPassInput.value;
    if (!password) return;

    authBtn.disabled = true;
    authBtn.textContent = 'Procesando...';

    try {
        const raw = localStorage.getItem(STORAGE_KEY);
        if (!raw) {
            vaultSalt = crypto.getRandomValues(new Uint8Array(16));
            cryptoKey = await deriveKey(password, vaultSalt);
            vaultEntries = [];
            await saveVaultToStorage();
        } else {
            const vaultObject = JSON.parse(raw);
            vaultSalt = base64ToBuf(vaultObject.salt);
            const candidateKey = await deriveKey(password, vaultSalt);
            
            const check = await decryptData(vaultObject.verifier, candidateKey);
            if (check !== 'VALID_VAULT_TOKEN') throw new Error('Invalid token');
            
            cryptoKey = candidateKey;
            vaultEntries = await Promise.all(
                vaultObject.entries.map(async item => {
                    const decryptedJson = await decryptData(item.payload, cryptoKey);
                    const parsed = JSON.parse(decryptedJson);
                    return { id: item.id, ...parsed };
                })
            );
        }

        masterPassInput.value = '';
        authScreen.style.display = 'none';
        vaultScreen.style.display = 'block';
        renderEntries();
    } catch (err) {
        authError.textContent = 'Contraseña incorrecta o archivo dañado.';
    } finally {
        authBtn.disabled = false;
        initAuthUI();
    }
});

addForm.addEventListener('submit', async e => {
    e.preventDefault();
    const newEntry = {
        id: crypto.randomUUID(),
        site: entrySiteInput.value.trim(),
        user: entryUserInput.value.trim(),
        pass: entryPassInput.value
    };

    vaultEntries.unshift(newEntry);
    await saveVaultToStorage();
    addForm.reset();
    renderEntries(searchInput.value);
});

genPassBtn.addEventListener('click', () => {
    const charset = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()_+-=[]{}|;:,.<>?';
    const values = crypto.getRandomValues(new Uint32Array(16));
    let password = '';
    for (let i = 0; i < 16; i++) {
        password += charset[values[i] % charset.length];
    }
    entryPassInput.value = password;
});

function renderEntries(filter = '') {
    entriesList.innerHTML = '';
    const term = filter.toLowerCase();
    const filtered = vaultEntries.filter(
        e => e.site.toLowerCase().includes(term) || e.user.toLowerCase().includes(term)
    );

    if (filtered.length === 0) {
        entriesList.innerHTML = '<p style="color: var(--text-muted); text-align: center; padding: 20px;">No hay contraseñas guardadas.</p>';
        return;
    }

    filtered.forEach(entry => {
        const div = document.createElement('div');
        div.className = 'entry-item';

        const info = document.createElement('div');
        info.className = 'entry-info';
        
        const title = document.createElement('h4');
        title.textContent = entry.site;
        
        const user = document.createElement('p');
        user.textContent = entry.user;
        
        info.appendChild(title);
        info.appendChild(user);

        const actions = document.createElement('div');
        actions.className = 'entry-actions';

        const passSpan = document.createElement('span');
        passSpan.className = 'pass-preview';
        passSpan.textContent = '••••••••••••';
        let visible = false;

        const toggleBtn = document.createElement('button');
        toggleBtn.className = 'btn secondary small';
        toggleBtn.textContent = 'Ver';
        toggleBtn.onclick = () => {
            visible = !visible;
            passSpan.textContent = visible ? entry.pass : '••••••••••••';
            toggleBtn.textContent = visible ? 'Ocultar' : 'Ver';
        };

        const copyBtn = document.createElement('button');
        copyBtn.className = 'btn secondary small';
        copyBtn.textContent = 'Copiar';
        copyBtn.onclick = async () => {
            await navigator.clipboard.writeText(entry.pass);
            copyBtn.textContent = '¡Copiado!';
            setTimeout(() => copyBtn.textContent = 'Copiar', 1500);
        };

        const delBtn = document.createElement('button');
        delBtn.className = 'btn danger small';
        delBtn.textContent = 'Eliminar';
        delBtn.onclick = async () => {
            if (confirm(`¿Eliminar la credencial de ${entry.site}?`)) {
                vaultEntries = vaultEntries.filter(item => item.id !== entry.id);
                await saveVaultToStorage();
                renderEntries(searchInput.value);
            }
        };

        actions.appendChild(passSpan);
        actions.appendChild(toggleBtn);
        actions.appendChild(copyBtn);
        actions.appendChild(delBtn);

        div.appendChild(info);
        div.appendChild(actions);
        entriesList.appendChild(div);
    });
}

searchInput.addEventListener('input', e => {
    renderEntries(e.target.value);
});

exportBtn.addEventListener('click', () => {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return;
    
    const blob = new Blob([raw], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    const date = new Date().toISOString().split('T')[0];
    a.href = url;
    a.download = `boveda-respaldo-${date}.json`;
    a.click();
    URL.revokeObjectURL(url);
});

function handleImport(fileInput, isUnlocked) {
    fileInput.addEventListener('change', e => {
        const file = e.target.files[0];
        if (!file) return;

        const reader = new FileReader();
        reader.onload = event => {
            try {
                const parsed = JSON.parse(event.target.result);
                if (!parsed.salt || !parsed.verifier || !Array.isArray(parsed.entries)) {
                    throw new Error('Formato inválido');
                }
                
                if (confirm('Importar este archivo reemplazará los datos actuales en este navegador. ¿Continuar?')) {
                    localStorage.setItem(STORAGE_KEY, JSON.stringify(parsed));
                    if (isUnlocked) {
                        lockVault();
                        alert('Respaldo importado. Ingresa la contraseña maestra correspondiente a ese archivo.');
                    } else {
                        initAuthUI();
                        authError.textContent = '';
                        alert('Respaldo cargado. Ingresa tu contraseña maestra para desbloquear.');
                    }
                }
            } catch (err) {
                alert('El archivo seleccionado no es un respaldo válido.');
            }
            fileInput.value = '';
        };
        reader.readAsText(file);
    });
}

function lockVault() {
    cryptoKey = null;
    vaultSalt = null;
    vaultEntries = [];
    entriesList.innerHTML = '';
    searchInput.value = '';
    vaultScreen.style.display = 'none';
    authScreen.style.display = 'block';
    initAuthUI();
}

lockBtn.addEventListener('click', lockVault);

resetVaultBtn.addEventListener('click', () => {
    if (confirm('¿Estás seguro de borrar toda la bóveda local? Esta acción no se puede deshacer si no tienes un respaldo JSON.')) {
        localStorage.removeItem(STORAGE_KEY);
        initAuthUI();
    }
});

handleImport(importInitInput, false);
handleImport(importVaultInput, true);
initAuthUI();
