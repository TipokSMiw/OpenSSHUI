window.downloadFileFromStream = async (fileName, contentStreamReference) => {
    const arrayBuffer = await contentStreamReference.arrayBuffer();
    const blob = new Blob([arrayBuffer]);
    const url = URL.createObjectURL(blob);
    try {
        const anchor = document.createElement('a');
        anchor.href = url;
        anchor.download = fileName ?? '';
        document.body.appendChild(anchor);
        anchor.click();
        anchor.remove();
    } finally {
        setTimeout(() => URL.revokeObjectURL(url), 1000);
    }
};

window.copyTextToClipboard = async (text) => {
    if (navigator.clipboard && window.isSecureContext) {
        try {
            await navigator.clipboard.writeText(text);
            return true;
        } catch {
            // Fall through to textarea fallback
        }
    }

    try {
        const textarea = document.createElement('textarea');
        textarea.value = text ?? '';
        textarea.setAttribute('readonly', '');
        textarea.style.position = 'fixed';
        textarea.style.left = '-9999px';
        textarea.style.top = '0';
        document.body.appendChild(textarea);
        textarea.focus();
        textarea.select();
        const copied = document.execCommand('copy');
        textarea.remove();
        return !!copied;
    } catch {
        return false;
    }
};

window.getAppLanguage = () => {
    try {
        const lang = localStorage.getItem('opensshui_lang') || 'th';
        document.documentElement.lang = lang;
        return lang;
    } catch {
        document.documentElement.lang = 'th';
        return 'th';
    }
};

window.setAppLanguage = (lang) => {
    try {
        localStorage.setItem('opensshui_lang', lang);
        document.documentElement.lang = lang;
    } catch {
        // ignore storage errors
    }
};
