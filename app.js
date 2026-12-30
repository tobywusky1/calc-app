(() => {
  'use strict';

  /* ==========================================================================
   * 1. UTILITIES
   * ========================================================================== */
  const $ = (id) => document.getElementById(id);

  function randomId() {
    if (crypto.randomUUID) return crypto.randomUUID();
    return 'id-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 10);
  }

  function bytesToBase64(bytes) {
    let binary = '';
    const chunk = 0x8000;
    for (let i = 0; i < bytes.length; i += chunk) {
      binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
    }
    return btoa(binary);
  }

  function base64ToBytes(b64) {
    const binary = atob(b64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  }

  function formatBytes(bytes) {
    if (!bytes || bytes <= 0) return '0 B';
    const units = ['B', 'KB', 'MB', 'GB'];
    const i = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
    const val = bytes / Math.pow(1024, i);
    return `${val >= 100 ? val.toFixed(0) : val.toFixed(1)} ${units[i]}`;
  }

  function formatDuration(sec) {
    if (!sec || !isFinite(sec)) return '0:00';
    const total = Math.floor(sec);
    const h = Math.floor(total / 3600);
    const m = Math.floor((total % 3600) / 60);
    const s = total % 60;
    if (h > 0) return `${h}:${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
    return `${m}:${String(s).padStart(2, '0')}`;
  }

  function formatDate(ts) {
    const d = new Date(ts);
    const y = d.getFullYear();
    const m = String(d.getMonth() + 1).padStart(2, '0');
    const day = String(d.getDate()).padStart(2, '0');
    const hh = String(d.getHours()).padStart(2, '0');
    const mm = String(d.getMinutes()).padStart(2, '0');
    return `${y}/${m}/${day} ${hh}:${mm}`;
  }

  let toastTimer = null;
  function showToast(msg, duration = 2600) {
    const el = $('toast');
    el.textContent = msg;
    el.classList.remove('hidden');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.add('hidden'), duration);
  }

  /* ==========================================================================
   * 2. CRYPTO MODULE (PBKDF2 + AES-256-GCM Key Wrapping)
   * ========================================================================== */
  const MAX_ENCRYPT_SIZE = 25 * 1024 * 1024; // Encrypt files <= 25MB in RAM safely on iOS
  const hasWebCrypto = !!(window.crypto && window.crypto.subtle);

  // Fallback lightweight hash when opened over non-HTTPS context (e.g., plain HTTP LAN)
  function fallbackHash(str) {
    let h1 = 0xdeadbeef ^ str.length;
    let h2 = 0x41c6ce57 ^ str.length;
    for (let i = 0; i < str.length; i++) {
      const ch = str.charCodeAt(i);
      h1 = Math.imul(h1 ^ ch, 2654435761);
      h2 = Math.imul(h2 ^ ch, 1597334677);
    }
    h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
    h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
    return (4294967296 * (2097151 & h2) + (h1 >>> 0)).toString(16);
  }

  const VaultCrypto = {
    activeDEK: null,

    async deriveKEK(pin, saltBytes) {
      const enc = new TextEncoder();
      const baseKey = await crypto.subtle.importKey(
        'raw',
        enc.encode(pin),
        'PBKDF2',
        false,
        ['deriveKey']
      );
      return crypto.subtle.deriveKey(
        {
          name: 'PBKDF2',
          salt: saltBytes,
          iterations: 120000,
          hash: 'SHA-256'
        },
        baseKey,
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt', 'decrypt']
      );
    },

    async createAuthRecord(pin) {
      if (!hasWebCrypto) {
        const salt = randomId();
        return {
          mode: 'local-only',
          salt,
          verifier: fallbackHash(salt + ':' + pin)
        };
      }
      const salt = crypto.getRandomValues(new Uint8Array(16));
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const rawDEK = crypto.getRandomValues(new Uint8Array(32));
      const kek = await this.deriveKEK(pin, salt);
      const wrapped = new Uint8Array(
        await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, kek, rawDEK)
      );
      this.activeDEK = await crypto.subtle.importKey(
        'raw',
        rawDEK,
        { name: 'AES-GCM' },
        true,
        ['encrypt', 'decrypt']
      );
      return {
        mode: 'aes-gcm',
        salt: bytesToBase64(salt),
        iv: bytesToBase64(iv),
        wrappedKey: bytesToBase64(wrapped)
      };
    },

    async verifyAndUnlock(pin, authRecord) {
      if (!authRecord) return false;
      if (authRecord.mode === 'local-only' || !hasWebCrypto) {
        if (authRecord.mode !== 'local-only') return false;
        return fallbackHash(authRecord.salt + ':' + pin) === authRecord.verifier;
      }
      try {
        const salt = base64ToBytes(authRecord.salt);
        const iv = base64ToBytes(authRecord.iv);
        const wrapped = base64ToBytes(authRecord.wrappedKey);
        const kek = await this.deriveKEK(pin, salt);
        const rawDEK = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, kek, wrapped);
        this.activeDEK = await crypto.subtle.importKey(
          'raw',
          rawDEK,
          { name: 'AES-GCM' },
          true,
          ['encrypt', 'decrypt']
        );
        return true;
      } catch {
        return false;
      }
    },

    async rewrapWithNewPin(newPin, authRecord) {
      if (!hasWebCrypto || !this.activeDEK || authRecord.mode === 'local-only') {
        const salt = randomId();
        return {
          mode: 'local-only',
          salt,
          verifier: fallbackHash(salt + ':' + newPin)
        };
      }
      const rawDEK = new Uint8Array(await crypto.subtle.exportKey('raw', this.activeDEK));
      const salt = crypto.getRandomValues(new Uint8Array(16));
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const kek = await this.deriveKEK(newPin, salt);
      const wrapped = new Uint8Array(
        await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, kek, rawDEK)
      );
      return {
        mode: 'aes-gcm',
        salt: bytesToBase64(salt),
        iv: bytesToBase64(iv),
        wrappedKey: bytesToBase64(wrapped)
      };
    },

    async encryptBlob(blob) {
      if (!hasWebCrypto || !this.activeDEK || blob.size > MAX_ENCRYPT_SIZE) {
        return { encrypted: false, iv: null, data: blob };
      }
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const buf = await blob.arrayBuffer();
      const cipher = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, this.activeDEK, buf);
      return {
        encrypted: true,
        iv: bytesToBase64(iv),
        data: new Blob([cipher], { type: 'application/octet-stream' })
      };
    },

    async decryptToBlob(data, encrypted, ivB64, mime) {
      if (!encrypted) {
        return data instanceof Blob ? data : new Blob([data], { type: mime });
      }
      if (!hasWebCrypto || !this.activeDEK) {
        throw new Error('Vault locked');
      }
      const iv = base64ToBytes(ivB64);
      const buf = await data.arrayBuffer();
      const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, this.activeDEK, buf);
      return new Blob([plain], { type: mime });
    },

    clearKey() {
      this.activeDEK = null;
    }
  };

  /* ==========================================================================
   * 3. INDEXEDDB STORAGE MODULE
   * ========================================================================== */
  const DB_NAME = 'CalcVaultDB';
  const DB_VERSION = 1;

  const VaultDB = {
    db: null,

    open() {
      if (this.db) return Promise.resolve(this.db);
      return new Promise((resolve, reject) => {
        const req = indexedDB.open(DB_NAME, DB_VERSION);
        req.onupgradeneeded = (e) => {
          const db = e.target.result;
          if (!db.objectStoreNames.contains('meta')) {
            db.createObjectStore('meta', { keyPath: 'key' });
          }
          if (!db.objectStoreNames.contains('media')) {
            const store = db.createObjectStore('media', { keyPath: 'id' });
            store.createIndex('createdAt', 'createdAt', { unique: false });
            store.createIndex('albumId', 'albumId', { unique: false });
          }
        };
        req.onsuccess = () => {
          this.db = req.result;
          resolve(this.db);
        };
        req.onerror = () => reject(req.error);
      });
    },

    async getMeta(key) {
      const db = await this.open();
      return new Promise((resolve, reject) => {
        const tx = db.transaction('meta', 'readonly');
        const req = tx.objectStore('meta').get(key);
        req.onsuccess = () => resolve(req.result ? req.result.value : null);
        req.onerror = () => reject(req.error);
      });
    },

    async setMeta(key, value) {
      const db = await this.open();
      return new Promise((resolve, reject) => {
        const tx = db.transaction('meta', 'readwrite');
        tx.objectStore('meta').put({ key, value });
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error);
      });
    },

    async addMedia(record) {
      const db = await this.open();
      return new Promise((resolve, reject) => {
        const tx = db.transaction('media', 'readwrite');
        tx.objectStore('media').put(record);
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error);
      });
    },

    async getMedia(id) {
      const db = await this.open();
      return new Promise((resolve, reject) => {
        const tx = db.transaction('media', 'readonly');
        const req = tx.objectStore('media').get(id);
        req.onsuccess = () => resolve(req.result || null);
        req.onerror = () => reject(req.error);
      });
    },

    async listMediaSummary() {
      const db = await this.open();
      return new Promise((resolve, reject) => {
        const items = [];
        const tx = db.transaction('media', 'readonly');
        const req = tx.objectStore('media').openCursor();
        req.onsuccess = (e) => {
          const cursor = e.target.result;
          if (cursor) {
            const r = cursor.value;
            items.push({
              id: r.id,
              name: r.name,
              mime: r.mime,
              mediaType: r.mediaType,
              size: r.size,
              width: r.width,
              height: r.height,
              duration: r.duration,
              albumId: r.albumId || 'default',
              createdAt: r.createdAt,
              encrypted: r.encrypted,
              thumbEncrypted: r.thumbEncrypted,
              thumbIv: r.thumbIv,
              thumb: r.thumb
            });
            cursor.continue();
          } else {
            items.sort((a, b) => b.createdAt - a.createdAt);
            resolve(items);
          }
        };
        req.onerror = () => reject(req.error);
      });
    },

    async getAllMediaFull() {
      const db = await this.open();
      return new Promise((resolve, reject) => {
        const tx = db.transaction('media', 'readonly');
        const req = tx.objectStore('media').getAll();
        req.onsuccess = () => resolve(req.result || []);
        req.onerror = () => reject(req.error);
      });
    },

    async updateMediaAlbum(id, albumId) {
      const item = await this.getMedia(id);
      if (!item) return;
      item.albumId = albumId;
      await this.addMedia(item);
    },

    async deleteMedia(id) {
      const db = await this.open();
      return new Promise((resolve, reject) => {
        const tx = db.transaction('media', 'readwrite');
        tx.objectStore('media').delete(id);
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error);
      });
    },

    async clearAllMedia() {
      const db = await this.open();
      return new Promise((resolve, reject) => {
        const tx = db.transaction('media', 'readwrite');
        tx.objectStore('media').clear();
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error);
      });
    }
  };

  /* ==========================================================================
   * 4. MEDIA THUMBNAIL GENERATOR
   * ========================================================================== */
  function generateImageThumb(file) {
    return new Promise((resolve) => {
      const url = URL.createObjectURL(file);
      const img = new Image();
      img.onload = () => {
        const maxSide = 360;
        const scale = Math.min(1, maxSide / Math.max(img.naturalWidth || 1, img.naturalHeight || 1));
        const w = Math.max(1, Math.round(img.naturalWidth * scale));
        const h = Math.max(1, Math.round(img.naturalHeight * scale));
        const canvas = document.createElement('canvas');
        canvas.width = w;
        canvas.height = h;
        const ctx = canvas.getContext('2d');
        ctx.drawImage(img, 0, 0, w, h);
        URL.revokeObjectURL(url);
        canvas.toBlob(
          (blob) => resolve({
            thumb: blob || file,
            width: img.naturalWidth,
            height: img.naturalHeight,
            duration: 0
          }),
          'image/jpeg',
          0.78
        );
      };
      img.onerror = () => {
        URL.revokeObjectURL(url);
        resolve({ thumb: null, width: 0, height: 0, duration: 0 });
      };
      img.src = url;
    });
  }

  function generateVideoThumb(file) {
    return new Promise((resolve) => {
      const url = URL.createObjectURL(file);
      const video = document.createElement('video');
      video.muted = true;
      video.playsInline = true;
      video.preload = 'metadata';

      let settled = false;
      const done = (res) => {
        if (settled) return;
        settled = true;
        URL.revokeObjectURL(url);
        video.src = '';
        resolve(res);
      };

      const timer = setTimeout(() => done({ thumb: null, width: 0, height: 0, duration: 0 }), 5000);

      video.onloadedmetadata = () => {
        const target = Math.min(0.25, (video.duration || 0) / 4);
        try {
          video.currentTime = target;
        } catch {
          clearTimeout(timer);
          done({ thumb: null, width: video.videoWidth, height: video.videoHeight, duration: video.duration || 0 });
        }
      };

      video.onseeked = () => {
        clearTimeout(timer);
        const vw = video.videoWidth || 320;
        const vh = video.videoHeight || 240;
        const maxSide = 360;
        const scale = Math.min(1, maxSide / Math.max(vw, vh));
        const canvas = document.createElement('canvas');
        canvas.width = Math.max(1, Math.round(vw * scale));
        canvas.height = Math.max(1, Math.round(vh * scale));
        const ctx = canvas.getContext('2d');
        ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
        canvas.toBlob(
          (blob) => done({
            thumb: blob,
            width: vw,
            height: vh,
            duration: video.duration || 0
          }),
          'image/jpeg',
          0.76
        );
      };

      video.onerror = () => {
        clearTimeout(timer);
        done({ thumb: null, width: 0, height: 0, duration: 0 });
      };

      video.src = url;
    });
  }

  /* ==========================================================================
   * 5. STATE & OBJECT URL MANAGEMENT
   * ========================================================================== */
  const state = {
    unlocked: false,
    authRecord: null,
    autoLock: true,
    albums: [], // Custom albums: [{ id, name }]
    currentFilter: 'all', // 'all' | 'photo' | 'video' | custom albumId
    items: [], // Metadata + encrypted/raw thumb
    filteredItems: [],
    selectMode: false,
    selectedIds: new Set(),
    viewerIndex: -1,
    viewerObjectUrl: null,
    thumbUrls: new Map(), // id -> blob URL
    moveTargetIds: []
  };

  function revokeThumbUrls() {
    for (const url of state.thumbUrls.values()) {
      URL.revokeObjectURL(url);
    }
    state.thumbUrls.clear();
  }

  function revokeViewerUrl() {
    if (state.viewerObjectUrl) {
      URL.revokeObjectURL(state.viewerObjectUrl);
      state.viewerObjectUrl = null;
    }
  }

  /* ==========================================================================
   * 6. AUTHENTIC iOS CALCULATOR ENGINE
   * ========================================================================== */
  const calc = {
    display: '0',
    rawDigits: '', // Tracks pure digit entry for PIN unlock
    prevValue: null,
    operator: null,
    waitingForOperand: false,
    lastOperand: null,
    lastOperator: null,
    expression: '',

    reset() {
      this.display = '0';
      this.rawDigits = '';
      this.prevValue = null;
      this.operator = null;
      this.waitingForOperand = false;
      this.lastOperand = null;
      this.lastOperator = null;
      this.expression = '';
      this.render();
    },

    inputDigit(d) {
      if (this.waitingForOperand) {
        this.display = d;
        this.rawDigits = d;
        this.waitingForOperand = false;
      } else {
        if (this.display === '0') {
          this.display = d;
          this.rawDigits = d;
        } else if (this.display.replace(/[^0-9]/g, '').length < 12) {
          this.display += d;
          this.rawDigits += d;
        }
      }
      this.render();
    },

    inputDot() {
      this.rawDigits = '';
      if (this.waitingForOperand) {
        this.display = '0.';
        this.waitingForOperand = false;
      } else if (!this.display.includes('.')) {
        this.display += '.';
      }
      this.render();
    },

    clear() {
      if (this.display !== '0' && !this.waitingForOperand) {
        this.display = '0';
        this.rawDigits = '';
      } else {
        this.reset();
        return;
      }
      this.render();
    },

    backspace() {
      if (this.waitingForOperand) return;
      if (this.display.length <= 1 || (this.display.length === 2 && this.display.startsWith('-'))) {
        this.display = '0';
        this.rawDigits = '';
      } else {
        this.display = this.display.slice(0, -1);
        this.rawDigits = this.rawDigits.slice(0, -1);
      }
      this.render();
    },

    toggleSign() {
      this.rawDigits = '';
      if (this.display === '0' || this.display === '错误') return;
      this.display = this.display.startsWith('-') ? this.display.slice(1) : '-' + this.display;
      this.render();
    },

    percent() {
      this.rawDigits = '';
      const num = parseFloat(this.display);
      if (isNaN(num)) return;
      this.display = this.formatResult(num / 100);
      this.render();
    },

    setOperator(op) {
      this.rawDigits = '';
      const inputVal = parseFloat(this.display);
      if (isNaN(inputVal)) return;

      if (this.prevValue === null) {
        this.prevValue = inputVal;
      } else if (this.operator && !this.waitingForOperand) {
        const result = this.compute(this.prevValue, inputVal, this.operator);
        this.display = this.formatResult(result);
        this.prevValue = isFinite(result) ? result : null;
      }

      this.operator = op;
      this.waitingForOperand = true;
      this.expression = `${this.formatDisplay(String(this.prevValue ?? 0))} ${this.opSymbol(op)}`;
      this.render();
    },

    async equals() {
      // Secret PIN check: only when pure digits entered with no active operator
      const candidatePin = this.rawDigits;
      if (
        !this.operator &&
        this.prevValue === null &&
        candidatePin.length >= 4 &&
        candidatePin.length <= 8 &&
        state.authRecord
      ) {
        const ok = await VaultCrypto.verifyAndUnlock(candidatePin, state.authRecord);
        if (ok) {
          this.reset();
          await openVault();
          return;
        }
      }

      const inputVal = parseFloat(this.display);
      if (isNaN(inputVal)) return;

      let a = this.prevValue;
      let b = inputVal;
      let op = this.operator;

      if (op === null) {
        if (this.lastOperator !== null && this.lastOperand !== null) {
          a = inputVal;
          b = this.lastOperand;
          op = this.lastOperator;
        } else {
          this.rawDigits = '';
          this.render();
          return;
        }
      } else {
        this.lastOperand = b;
        this.lastOperator = op;
      }

      const result = this.compute(a, b, op);
      this.expression = `${this.formatDisplay(String(a))} ${this.opSymbol(op)} ${this.formatDisplay(String(b))} =`;
      this.display = this.formatResult(result);
      this.prevValue = null;
      this.operator = null;
      this.waitingForOperand = true;
      this.rawDigits = '';
      this.render();
    },

    compute(a, b, op) {
      switch (op) {
        case '+': return a + b;
        case '-': return a - b;
        case '*': return a * b;
        case '/': return b === 0 ? NaN : a / b;
        default: return b;
      }
    },

    opSymbol(op) {
      return { '+': '+', '-': '−', '*': '×', '/': '÷' }[op] || '';
    },

    formatResult(num) {
      if (!isFinite(num)) return '错误';
      const fixed = parseFloat(num.toPrecision(12));
      const str = String(fixed);
      if (str.length > 11) {
        return num.toExponential(5).replace(/\.?0+e/, 'e');
      }
      return str;
    },

    formatDisplay(raw) {
      if (raw === '错误' || raw.includes('e')) return raw;
      const neg = raw.startsWith('-');
      const unsigned = neg ? raw.slice(1) : raw;
      const [intPart, decPart] = unsigned.split('.');
      const formattedInt = intPart.replace(/\B(?=(\d{3})+(?!\d))/g, ',');
      return (neg ? '-' : '') + formattedInt + (decPart !== undefined ? '.' + decPart : '');
    },

    render() {
      const valEl = $('calc-value');
      const exprEl = $('calc-expression');
      const clearBtn = $('btn-clear');

      const text = this.formatDisplay(this.display);
      valEl.textContent = text;
      exprEl.textContent = this.expression;
      clearBtn.textContent = (this.display !== '0' && !this.waitingForOperand) ? 'C' : 'AC';

      // Dynamic font scaling just like iOS Calculator
      const len = text.length;
      let size = 84;
      if (len > 12) size = 44;
      else if (len > 10) size = 52;
      else if (len > 8) size = 62;
      else if (len > 6) size = 72;
      valEl.style.fontSize = size + 'px';

      document.querySelectorAll('.calc-btn.op[data-op]').forEach((btn) => {
        btn.classList.toggle('selected', this.waitingForOperand && this.operator === btn.dataset.op);
      });
    }
  };

  /* ==========================================================================
   * 7. VAULT LIFECYCLE (UNLOCK / LOCK / AUTO-LOCK)
   * ========================================================================== */
  async function openVault() {
    state.unlocked = true;
    $('calc-screen').classList.remove('active');
    $('vault-screen').classList.add('active');
    $('vault-screen').setAttribute('aria-hidden', 'false');

    const albums = await VaultDB.getMeta('albums');
    state.albums = Array.isArray(albums) ? albums : [];

    await refreshVaultItems();
  }

  function lockVault() {
    if (!state.unlocked) return;
    state.unlocked = false;
    state.selectMode = false;
    state.selectedIds.clear();
    state.items = [];
    state.filteredItems = [];

    closeViewer();
    closeAllModals();
    VaultCrypto.clearKey();
    revokeThumbUrls();
    revokeViewerUrl();

    $('media-grid').innerHTML = '';
    $('batch-bar').classList.add('hidden');
    $('btn-select-mode').classList.remove('active-mode');
    $('btn-select-mode').textContent = '选择';

    $('vault-screen').classList.remove('active');
    $('vault-screen').setAttribute('aria-hidden', 'true');
    $('calc-screen').classList.add('active');
    calc.reset();
  }

  function closeAllModals() {
    ['settings-modal', 'pin-modal', 'album-modal', 'new-album-modal'].forEach((id) => {
      $(id).classList.add('hidden');
    });
  }

  /* ==========================================================================
   * 8. VAULT RENDERING & ALBUMS
   * ========================================================================== */
  async function refreshVaultItems() {
    state.items = await VaultDB.listMediaSummary();
    renderAlbumStrip();
    applyFilterAndRender();
  }

  function renderAlbumStrip() {
    const strip = $('album-strip');
    strip.innerHTML = '';

    const builtins = [
      { id: 'all', name: '全部' },
      { id: 'photo', name: '照片' },
      { id: 'video', name: '视频' }
    ];

    const allChips = [...builtins, ...state.albums];
    for (const alb of allChips) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'album-chip' + (state.currentFilter === alb.id ? ' active' : '');
      btn.textContent = alb.name;
      btn.onclick = () => {
        state.currentFilter = alb.id;
        renderAlbumStrip();
        applyFilterAndRender();
      };
      strip.appendChild(btn);
    }

    const addBtn = document.createElement('button');
    addBtn.type = 'button';
    addBtn.className = 'album-chip add-chip';
    addBtn.textContent = '+ 新建相册';
    addBtn.onclick = () => {
      $('new-album-name').value = '';
      $('new-album-modal').classList.remove('hidden');
      setTimeout(() => $('new-album-name').focus(), 80);
    };
    strip.appendChild(addBtn);
  }

  function getCurrentAlbumTitle() {
    if (state.currentFilter === 'all') return '全部项目';
    if (state.currentFilter === 'photo') return '照片';
    if (state.currentFilter === 'video') return '视频';
    const found = state.albums.find((a) => a.id === state.currentFilter);
    return found ? found.name : '全部项目';
  }

  function applyFilterAndRender() {
    state.filteredItems = state.items.filter((item) => {
      if (state.currentFilter === 'all') return true;
      if (state.currentFilter === 'photo') return item.mediaType === 'image';
      if (state.currentFilter === 'video') return item.mediaType === 'video';
      return item.albumId === state.currentFilter;
    });

    $('vault-title').textContent = getCurrentAlbumTitle();
    $('vault-count').textContent = `${state.filteredItems.length} 项`;

    const grid = $('media-grid');
    const empty = $('empty-state');
    grid.classList.toggle('select-mode', state.selectMode);

    if (state.filteredItems.length === 0) {
      grid.innerHTML = '';
      empty.classList.remove('hidden');
      return;
    }

    empty.classList.add('hidden');
    grid.innerHTML = '';

    for (let idx = 0; idx < state.filteredItems.length; idx++) {
      const item = state.filteredItems[idx];
      const tile = document.createElement('div');
      tile.className = 'media-tile' + (state.selectedIds.has(item.id) ? ' selected' : '');
      tile.setAttribute('role', 'listitem');
      tile.dataset.id = item.id;

      const img = document.createElement('img');
      img.alt = item.name || '媒体';
      img.loading = 'lazy';
      loadThumbIntoImg(item, img);
      tile.appendChild(img);

      if (item.mediaType === 'video') {
        const badge = document.createElement('span');
        badge.className = 'video-badge';
        badge.innerHTML = `▶ ${formatDuration(item.duration)}`;
        tile.appendChild(badge);
      }

      const check = document.createElement('span');
      check.className = 'select-indicator';
      check.textContent = state.selectedIds.has(item.id) ? '✓' : '';
      tile.appendChild(check);

      tile.onclick = () => {
        if (state.selectMode) {
          toggleSelectItem(item.id, tile, check);
        } else {
          openViewer(idx);
        }
      };

      grid.appendChild(tile);
    }
  }

  async function loadThumbIntoImg(item, imgEl) {
    if (state.thumbUrls.has(item.id)) {
      imgEl.src = state.thumbUrls.get(item.id);
      return;
    }
    try {
      if (item.thumb) {
        const blob = await VaultCrypto.decryptToBlob(
          item.thumb,
          item.thumbEncrypted,
          item.thumbIv,
          'image/jpeg'
        );
        const url = URL.createObjectURL(blob);
        state.thumbUrls.set(item.id, url);
        imgEl.src = url;
      } else {
        // Fallback placeholder SVG for videos without extracted frame
        imgEl.src = 'data:image/svg+xml,' + encodeURIComponent(
          '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 120 120"><rect width="120" height="120" fill="#1c1c1e"/><polygon points="48,38 86,60 48,82" fill="#98989f"/></svg>'
        );
      }
    } catch {
      // Ignore if locked mid-render
    }
  }

  function toggleSelectItem(id, tile, check) {
    if (state.selectedIds.has(id)) {
      state.selectedIds.delete(id);
      tile.classList.remove('selected');
      check.textContent = '';
    } else {
      state.selectedIds.add(id);
      tile.classList.add('selected');
      check.textContent = '✓';
    }
    $('batch-count').textContent = `已选 ${state.selectedIds.size} 项`;
  }

  function setSelectMode(enabled) {
    state.selectMode = enabled;
    state.selectedIds.clear();
    $('btn-select-mode').classList.toggle('active-mode', enabled);
    $('btn-select-mode').textContent = enabled ? '完成' : '选择';
    $('batch-bar').classList.toggle('hidden', !enabled);
    $('batch-count').textContent = '已选 0 项';
    applyFilterAndRender();
  }

  /* ==========================================================================
   * 9. MEDIA IMPORT
   * ========================================================================== */
  async function handleFileImport(files) {
    const list = Array.from(files || []).filter(
      (f) => f.type.startsWith('image/') || f.type.startsWith('video/')
    );
    if (!list.length) {
      showToast('请选择图片或视频文件');
      return;
    }

    const banner = $('import-progress');
    const textEl = $('import-progress-text');
    const pctEl = $('import-progress-pct');
    const barEl = $('import-progress-bar');

    banner.classList.remove('hidden');
    const targetAlbum =
      state.currentFilter !== 'all' &&
      state.currentFilter !== 'photo' &&
      state.currentFilter !== 'video'
        ? state.currentFilter
        : 'default';

    let importedCount = 0;
    for (let i = 0; i < list.length; i++) {
      const file = list[i];
      const pct = Math.round(((i + 0.5) / list.length) * 100);
      textEl.textContent = `正在加密导入 (${i + 1}/${list.length})...`;
      pctEl.textContent = `${pct}%`;
      barEl.style.width = `${pct}%`;

      try {
        const isVideo = file.type.startsWith('video/');
        const meta = isVideo ? await generateVideoThumb(file) : await generateImageThumb(file);
        const encMain = await VaultCrypto.encryptBlob(file);
        const encThumb = meta.thumb
          ? await VaultCrypto.encryptBlob(meta.thumb)
          : { encrypted: false, iv: null, data: null };

        await VaultDB.addMedia({
          id: randomId(),
          name: file.name || (isVideo ? 'video.mp4' : 'photo.jpg'),
          mime: file.type || (isVideo ? 'video/mp4' : 'image/jpeg'),
          mediaType: isVideo ? 'video' : 'image',
          size: file.size,
          width: meta.width,
          height: meta.height,
          duration: meta.duration,
          albumId: targetAlbum,
          createdAt: Date.now() + i,
          encrypted: encMain.encrypted,
          iv: encMain.iv,
          data: encMain.data,
          thumbEncrypted: encThumb.encrypted,
          thumbIv: encThumb.iv,
          thumb: encThumb.data
        });
        importedCount++;
      } catch (err) {
        console.error('Import failed:', err);
      }
    }

    barEl.style.width = '100%';
    pctEl.textContent = '100%';
    setTimeout(() => banner.classList.add('hidden'), 350);

    await refreshVaultItems();
    showToast(`已导入 ${importedCount} 项，现在可去系统「照片」删除原件`, 3600);
  }

  /* ==========================================================================
   * 10. FULLSCREEN LIGHTBOX VIEWER
   * ========================================================================== */
  async function openViewer(index) {
    if (index < 0 || index >= state.filteredItems.length) return;
    state.viewerIndex = index;
    const summary = state.filteredItems[index];

    $('viewer-modal').classList.remove('hidden');
    $('viewer-info-drawer').classList.add('hidden');
    $('viewer-date').textContent = formatDate(summary.createdAt);
    $('viewer-sub').textContent = `${index + 1} / ${state.filteredItems.length}`;
    $('viewer-prev').classList.toggle('hidden', index === 0);
    $('viewer-next').classList.toggle('hidden', index === state.filteredItems.length - 1);

    const wrap = $('viewer-media-wrap');
    wrap.innerHTML = '<div style="color:#98989f;font-size:14px;">加载中...</div>';
    revokeViewerUrl();

    try {
      const full = await VaultDB.getMedia(summary.id);
      if (!full || !state.unlocked) return;
      const blob = await VaultCrypto.decryptToBlob(full.data, full.encrypted, full.iv, full.mime);
      const url = URL.createObjectURL(blob);
      state.viewerObjectUrl = url;

      wrap.innerHTML = '';
      if (full.mediaType === 'video') {
        const video = document.createElement('video');
        video.src = url;
        video.controls = true;
        video.playsInline = true;
        video.setAttribute('playsinline', '');
        video.setAttribute('webkit-playsinline', '');
        video.preload = 'metadata';
        wrap.appendChild(video);
      } else {
        const img = document.createElement('img');
        img.src = url;
        img.alt = full.name;
        img.ondblclick = () => img.classList.toggle('zoomed');
        wrap.appendChild(img);
      }

      const albName =
        state.albums.find((a) => a.id === full.albumId)?.name || '默认相册';
      $('viewer-info-drawer').innerHTML = `
        <div><strong>文件名：</strong>${escapeHtml(full.name)}</div>
        <div><strong>大小：</strong>${formatBytes(full.size)}${full.width ? ` · ${full.width} × ${full.height}` : ''}${full.duration ? ` · ${formatDuration(full.duration)}` : ''}</div>
        <div><strong>所属相册：</strong>${escapeHtml(albName)}</div>
        <div><strong>存储方式：</strong>${full.encrypted ? '本机 AES-256-GCM 加密' : '本机沙盒隔离存储'}</div>
      `;
    } catch {
      wrap.innerHTML = '<div style="color:#ff453a;font-size:14px;">加载失败</div>';
    }
  }

  function closeViewer() {
    const vid = $('viewer-media-wrap').querySelector('video');
    if (vid) {
      vid.pause();
      vid.src = '';
    }
    $('viewer-media-wrap').innerHTML = '';
    $('viewer-modal').classList.add('hidden');
    state.viewerIndex = -1;
    revokeViewerUrl();
  }

  function escapeHtml(str) {
    return String(str || '').replace(/[&<>"']/g, (c) => ({
      '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
    }[c]));
  }

  async function downloadSingleItem(id) {
    const full = await VaultDB.getMedia(id);
    if (!full) return;
    const blob = await VaultCrypto.decryptToBlob(full.data, full.encrypted, full.iv, full.mime);
    triggerDownload(blob, full.name || 'media');
    showToast('已导出原文件');
  }

  function triggerDownload(blob, filename) {
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 4000);
  }

  /* ==========================================================================
   * 11. ALBUM PICKER & BACKUP EXPORT / RESTORE
   * ========================================================================== */
  function openMoveModal(ids) {
    state.moveTargetIds = ids;
    const list = $('album-picker-list');
    list.innerHTML = '';

    const options = [{ id: 'default', name: '默认相册（未分类）' }, ...state.albums];
    for (const opt of options) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'album-picker-item';
      btn.textContent = opt.name;
      btn.onclick = async () => {
        for (const id of state.moveTargetIds) {
          await VaultDB.updateMediaAlbum(id, opt.id);
        }
        $('album-modal').classList.add('hidden');
        if (state.selectMode) setSelectMode(false);
        await refreshVaultItems();
        showToast(`已移动到「${opt.name}」`);
      };
      list.appendChild(btn);
    }
    $('album-modal').classList.remove('hidden');
  }

  async function openSettingsModal() {
    const totalSize = state.items.reduce((acc, it) => acc + (it.size || 0), 0);
    $('stat-total').textContent = `${state.items.length} 项`;
    $('stat-size').textContent = formatBytes(totalSize);
    $('stat-crypto').textContent = state.authRecord?.mode === 'aes-gcm' ? 'AES-256' : '本地隔离';
    $('toggle-autolock').checked = state.autoLock;
    $('settings-modal').classList.remove('hidden');
  }

  async function exportBackupFile() {
    showToast('正在打包本地备份...', 3000);
    const all = await VaultDB.getAllMediaFull();
    const payload = {
      format: 'calc-vault-backup',
      version: 1,
      exportedAt: Date.now(),
      albums: state.albums,
      items: []
    };

    for (const r of all) {
      const plainBlob = await VaultCrypto.decryptToBlob(r.data, r.encrypted, r.iv, r.mime);
      const dataBytes = new Uint8Array(await plainBlob.arrayBuffer());
      let thumbB64 = null;
      if (r.thumb) {
        const thumbBlob = await VaultCrypto.decryptToBlob(r.thumb, r.thumbEncrypted, r.thumbIv, 'image/jpeg');
        thumbB64 = bytesToBase64(new Uint8Array(await thumbBlob.arrayBuffer()));
      }
      payload.items.push({
        id: r.id,
        name: r.name,
        mime: r.mime,
        mediaType: r.mediaType,
        size: r.size,
        width: r.width,
        height: r.height,
        duration: r.duration,
        albumId: r.albumId,
        createdAt: r.createdAt,
        dataB64: bytesToBase64(dataBytes),
        thumbB64
      });
    }

    const blob = new Blob([JSON.stringify(payload)], { type: 'application/json' });
    const stamp = new Date().toISOString().slice(0, 10);
    triggerDownload(blob, `vault-backup-${stamp}.cvault`);
    showToast(`备份完成（${payload.items.length} 项）`);
  }

  async function importBackupFile(file) {
    if (!file) return;
    try {
      showToast('正在恢复备份...', 3000);
      const text = await file.text();
      const parsed = JSON.parse(text);
      if (parsed.format !== 'calc-vault-backup' || !Array.isArray(parsed.items)) {
        showToast('无效的备份文件');
        return;
      }

      if (Array.isArray(parsed.albums)) {
        const existingIds = new Set(state.albums.map((a) => a.id));
        for (const a of parsed.albums) {
          if (a.id && a.name && !existingIds.has(a.id)) {
            state.albums.push({ id: a.id, name: a.name });
          }
        }
        await VaultDB.setMeta('albums', state.albums);
      }

      let restored = 0;
      for (const it of parsed.items) {
        const rawBlob = new Blob([base64ToBytes(it.dataB64)], { type: it.mime });
        const encMain = await VaultCrypto.encryptBlob(rawBlob);
        let encThumb = { encrypted: false, iv: null, data: null };
        if (it.thumbB64) {
          const tBlob = new Blob([base64ToBytes(it.thumbB64)], { type: 'image/jpeg' });
          encThumb = await VaultCrypto.encryptBlob(tBlob);
        }
        await VaultDB.addMedia({
          id: it.id || randomId(),
          name: it.name,
          mime: it.mime,
          mediaType: it.mediaType,
          size: it.size,
          width: it.width || 0,
          height: it.height || 0,
          duration: it.duration || 0,
          albumId: it.albumId || 'default',
          createdAt: it.createdAt || Date.now(),
          encrypted: encMain.encrypted,
          iv: encMain.iv,
          data: encMain.data,
          thumbEncrypted: encThumb.encrypted,
          thumbIv: encThumb.iv,
          thumb: encThumb.data
        });
        restored++;
      }

      await refreshVaultItems();
      $('settings-modal').classList.add('hidden');
      showToast(`已成功恢复 ${restored} 项`);
    } catch {
      showToast('备份文件解析失败');
    }
  }

  /* ==========================================================================
   * 12. EVENT WIRING & INITIALIZATION
   * ========================================================================== */
  function bindEvents() {
    // Calculator buttons
    document.querySelectorAll('.calc-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        if (btn.dataset.num !== undefined) {
          calc.inputDigit(btn.dataset.num);
        } else if (btn.dataset.op) {
          calc.setOperator(btn.dataset.op);
        } else if (btn.dataset.action === 'clear') {
          calc.clear();
        } else if (btn.dataset.action === 'sign') {
          calc.toggleSign();
        } else if (btn.dataset.action === 'percent') {
          calc.percent();
        } else if (btn.dataset.action === 'dot') {
          calc.inputDot();
        } else if (btn.dataset.action === 'equals') {
          calc.equals();
        }
      });
    });

    // Swipe or tap calculator display to backspace
    let touchStartX = 0;
    $('calc-display-area').addEventListener('touchstart', (e) => {
      touchStartX = e.touches[0].clientX;
    }, { passive: true });
    $('calc-display-area').addEventListener('touchend', (e) => {
      const dx = e.changedTouches[0].clientX - touchStartX;
      if (Math.abs(dx) > 36) calc.backspace();
    });
    $('calc-display-area').addEventListener('click', () => calc.backspace());

    // Keyboard support for desktop testing
    window.addEventListener('keydown', (e) => {
      if (state.unlocked) {
        if (!$('viewer-modal').classList.contains('hidden')) {
          if (e.key === 'Escape') closeViewer();
          if (e.key === 'ArrowLeft' && state.viewerIndex > 0) openViewer(state.viewerIndex - 1);
          if (e.key === 'ArrowRight' && state.viewerIndex < state.filteredItems.length - 1) openViewer(state.viewerIndex + 1);
        }
        return;
      }
      if (!$('setup-modal').classList.contains('hidden')) return;
      if (e.key >= '0' && e.key <= '9') calc.inputDigit(e.key);
      else if (e.key === '.') calc.inputDot();
      else if (['+', '-', '*', '/'].includes(e.key)) calc.setOperator(e.key);
      else if (e.key === 'Enter' || e.key === '=') { e.preventDefault(); calc.equals(); }
      else if (e.key === 'Backspace') calc.backspace();
      else if (e.key === 'Escape') calc.reset();
    });

    // First-time PIN setup
    $('setup-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const pin = $('setup-pin').value.trim();
      const confirmPin = $('setup-pin-confirm').value.trim();
      const errEl = $('setup-error');

      if (!/^[0-9]{4,8}$/.test(pin)) {
        errEl.textContent = '请输入 4～8 位纯数字密码';
        errEl.classList.remove('hidden');
        return;
      }
      if (pin !== confirmPin) {
        errEl.textContent = '两次输入的密码不一致';
        errEl.classList.remove('hidden');
        return;
      }
      errEl.classList.add('hidden');

      const record = await VaultCrypto.createAuthRecord(pin);
      await VaultDB.setMeta('auth', record);
      await VaultDB.setMeta('autoLock', true);
      state.authRecord = record;
      VaultCrypto.clearKey();

      $('setup-modal').classList.add('hidden');
      $('setup-pin').value = '';
      $('setup-pin-confirm').value = '';
      showToast('密码已设置！输入密码按 = 即可进入', 3200);
    });

    // Vault header actions
    $('btn-lock').addEventListener('click', lockVault);
    $('btn-import').addEventListener('click', () => $('file-input').click());
    $('btn-empty-import').addEventListener('click', () => $('file-input').click());
    $('file-input').addEventListener('change', (e) => {
      handleFileImport(e.target.files);
      e.target.value = '';
    });

    $('btn-select-mode').addEventListener('click', () => setSelectMode(!state.selectMode));
    $('btn-settings').addEventListener('click', openSettingsModal);

    // Batch actions
    $('btn-batch-move').addEventListener('click', () => {
      if (!state.selectedIds.size) return showToast('请先选择项目');
      openMoveModal(Array.from(state.selectedIds));
    });

    $('btn-batch-export').addEventListener('click', async () => {
      if (!state.selectedIds.size) return showToast('请先选择项目');
      for (const id of state.selectedIds) {
        await downloadSingleItem(id);
      }
      setSelectMode(false);
    });

    $('btn-batch-delete').addEventListener('click', async () => {
      if (!state.selectedIds.size) return showToast('请先选择项目');
      if (!confirm(`确定永久删除选中的 ${state.selectedIds.size} 项吗？`)) return;
      for (const id of state.selectedIds) {
        await VaultDB.deleteMedia(id);
        if (state.thumbUrls.has(id)) {
          URL.revokeObjectURL(state.thumbUrls.get(id));
          state.thumbUrls.delete(id);
        }
      }
      setSelectMode(false);
      await refreshVaultItems();
      showToast('已删除所选项目');
    });

    // Viewer controls
    $('viewer-close').addEventListener('click', closeViewer);
    $('viewer-prev').addEventListener('click', () => openViewer(state.viewerIndex - 1));
    $('viewer-next').addEventListener('click', () => openViewer(state.viewerIndex + 1));
    $('viewer-info-btn').addEventListener('click', () => {
      $('viewer-info-drawer').classList.toggle('hidden');
    });
    $('viewer-move').addEventListener('click', () => {
      const item = state.filteredItems[state.viewerIndex];
      if (item) openMoveModal([item.id]);
    });
    $('viewer-download').addEventListener('click', () => {
      const item = state.filteredItems[state.viewerIndex];
      if (item) downloadSingleItem(item.id);
    });
    $('viewer-delete').addEventListener('click', async () => {
      const item = state.filteredItems[state.viewerIndex];
      if (!item) return;
      if (!confirm('确定永久删除这一项吗？')) return;
      await VaultDB.deleteMedia(item.id);
      if (state.thumbUrls.has(item.id)) {
        URL.revokeObjectURL(state.thumbUrls.get(item.id));
        state.thumbUrls.delete(item.id);
      }
      const nextIdx = state.viewerIndex;
      closeViewer();
      await refreshVaultItems();
      if (state.filteredItems.length > 0) {
        openViewer(Math.min(nextIdx, state.filteredItems.length - 1));
      }
      showToast('已删除');
    });

    // Swipe navigation in viewer
    let viewerTouchX = 0;
    $('viewer-stage').addEventListener('touchstart', (e) => {
      viewerTouchX = e.touches[0].clientX;
    }, { passive: true });
    $('viewer-stage').addEventListener('touchend', (e) => {
      const dx = e.changedTouches[0].clientX - viewerTouchX;
      if (dx > 60 && state.viewerIndex > 0) openViewer(state.viewerIndex - 1);
      else if (dx < -60 && state.viewerIndex < state.filteredItems.length - 1) openViewer(state.viewerIndex + 1);
    });

    // Settings modal
    $('settings-close').addEventListener('click', () => $('settings-modal').classList.add('hidden'));
    $('toggle-autolock').addEventListener('change', async (e) => {
      state.autoLock = e.target.checked;
      await VaultDB.setMeta('autoLock', state.autoLock);
    });
    $('btn-export-backup').addEventListener('click', exportBackupFile);
    $('btn-import-backup').addEventListener('click', () => $('backup-file-input').click());
    $('backup-file-input').addEventListener('change', (e) => {
      importBackupFile(e.target.files[0]);
      e.target.value = '';
    });
    $('btn-change-pin-open').addEventListener('click', () => {
      $('settings-modal').classList.add('hidden');
      $('old-pin').value = '';
      $('new-pin').value = '';
      $('new-pin-confirm').value = '';
      $('change-pin-error').classList.add('hidden');
      $('pin-modal').classList.remove('hidden');
    });
    $('btn-wipe-all').addEventListener('click', async () => {
      if (!confirm('警告：这将永久删除相册内全部照片与视频，且无法恢复！确定继续吗？')) return;
      await VaultDB.clearAllMedia();
      revokeThumbUrls();
      await refreshVaultItems();
      $('settings-modal').classList.add('hidden');
      showToast('已清空全部内容');
    });

    // Change PIN modal
    $('pin-modal-close').addEventListener('click', () => $('pin-modal').classList.add('hidden'));
    $('change-pin-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const oldPin = $('old-pin').value.trim();
      const newPin = $('new-pin').value.trim();
      const newPin2 = $('new-pin-confirm').value.trim();
      const errEl = $('change-pin-error');

      if (!/^[0-9]{4,8}$/.test(newPin)) {
        errEl.textContent = '新密码必须是 4～8 位纯数字';
        errEl.classList.remove('hidden');
        return;
      }
      if (newPin !== newPin2) {
        errEl.textContent = '两次输入的新密码不一致';
        errEl.classList.remove('hidden');
        return;
      }
      const valid = await VaultCrypto.verifyAndUnlock(oldPin, state.authRecord);
      if (!valid) {
        errEl.textContent = '当前密码不正确';
        errEl.classList.remove('hidden');
        return;
      }

      const updated = await VaultCrypto.rewrapWithNewPin(newPin, state.authRecord);
      await VaultDB.setMeta('auth', updated);
      state.authRecord = updated;
      $('pin-modal').classList.add('hidden');
      showToast('解锁密码已更新');
    });

    // Album modals
    $('album-modal-close').addEventListener('click', () => $('album-modal').classList.add('hidden'));
    $('new-album-close').addEventListener('click', () => $('new-album-modal').classList.add('hidden'));
    $('new-album-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const name = $('new-album-name').value.trim();
      if (!name) return;
      state.albums.push({ id: 'alb-' + randomId().slice(0, 8), name });
      await VaultDB.setMeta('albums', state.albums);
      $('new-album-modal').classList.add('hidden');
      renderAlbumStrip();
      showToast(`已创建相册「${name}」`);
    });

    // Auto-lock when app goes to background or screen locks
    document.addEventListener('visibilitychange', () => {
      if (document.hidden && state.unlocked && state.autoLock) {
        lockVault();
      }
    });
    window.addEventListener('pagehide', () => {
      if (state.unlocked && state.autoLock) {
        lockVault();
      }
    });
  }

  async function init() {
    bindEvents();
    calc.render();

    // Register Service Worker for offline PWA support
    if ('serviceWorker' in navigator && location.protocol.startsWith('http')) {
      navigator.serviceWorker.register('./sw.js').catch(() => {});
    }

    await VaultDB.open();
    state.authRecord = await VaultDB.getMeta('auth');
    const savedAutoLock = await VaultDB.getMeta('autoLock');
    state.autoLock = savedAutoLock === null ? true : !!savedAutoLock;

    if (!state.authRecord) {
      $('setup-modal').classList.remove('hidden');
    }
  }

  init();
})();
