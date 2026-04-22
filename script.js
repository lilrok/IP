const COMMON_ROOTS = [
    "password", "qwerty", "asdf", "admin", "welcome", "letmein", "iloveyou", "dragon", "monkey",
    "football", "baseball", "superman", "master", "user", "login", "crypto", "guard"
];

const SPECIAL_CHARS = "!@#$%^&*";
const LOWER_CHARS = "abcdefghijklmnopqrstuvwxyz";
const UPPER_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGIT_CHARS = "0123456789";
const BLACKLIST = typeof COMMON_PASSWORDS !== "undefined" ? COMMON_PASSWORDS : new Set();
const BRUTE_FORCE_GUESSES_PER_SECOND = 6.7e9;

function secureRandomInt(max) {
    if (!Number.isInteger(max) || max <= 0) {
        throw new Error("max must be a positive integer");
    }

    const limit = Math.floor(0x100000000 / max) * max;
    const buffer = new Uint32Array(1);

    while (true) {
        window.crypto.getRandomValues(buffer);
        if (buffer[0] < limit) {
            return buffer[0] % max;
        }
    }
}

function pickRandom(source) {
    return source[secureRandomInt(source.length)];
}

function shuffleSecure(items) {
    for (let i = items.length - 1; i > 0; i--) {
        const j = secureRandomInt(i + 1);
        [items[i], items[j]] = [items[j], items[i]];
    }
    return items;
}

function generatePassword() {
    const len = Number(document.getElementById("len").value);
    const useNum = document.getElementById("num").checked;
    const useSym = document.getElementById("sym").checked;

    const mandatoryGroups = [LOWER_CHARS, UPPER_CHARS];
    let allowedChars = LOWER_CHARS + UPPER_CHARS;

    if (useNum) {
        mandatoryGroups.push(DIGIT_CHARS);
        allowedChars += DIGIT_CHARS;
    }

    if (useSym) {
        mandatoryGroups.push(SPECIAL_CHARS);
        allowedChars += SPECIAL_CHARS;
    }

    const passwordChars = mandatoryGroups.map(pickRandom);
    while (passwordChars.length < len) {
        passwordChars.push(pickRandom(allowedChars));
    }

    const password = shuffleSecure(passwordChars).join("");
    document.getElementById("genResult").value = password;
    document.getElementById("checkInput").value = password;
    analyzePassword();
}

function normalizeForDictionary(value) {
    const lower = value.toLowerCase();
    const map = { "@": "a", "$": "s", "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "!": "i" };
    let out = "";

    for (const ch of lower) {
        out += map[ch] || ch;
    }

    return out.replace(/[^a-z0-9]/g, "");
}

function hasKeyboardPattern(value) {
    const p = value.toLowerCase();
    const lines = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890"];

    for (const line of lines) {
        for (let i = 0; i <= line.length - 3; i++) {
            const part = line.slice(i, i + 3);
            const reversed = part.split("").reverse().join("");
            if (p.includes(part) || p.includes(reversed)) {
                return true;
            }
        }
    }

    return false;
}

function hasSequentialRuns(value) {
    const p = value.toLowerCase();

    for (let i = 0; i < p.length - 2; i++) {
        const a = p.charCodeAt(i);
        const b = p.charCodeAt(i + 1);
        const c = p.charCodeAt(i + 2);

        if (b === a + 1 && c === b + 1) return true;
        if (b === a - 1 && c === b - 1) return true;
    }

    return false;
}

function longestRepeatRun(value) {
    if (!value) return 0;

    let maxRun = 1;
    let currentRun = 1;

    for (let i = 1; i < value.length; i++) {
        if (value[i] === value[i - 1]) {
            currentRun += 1;
            maxRun = Math.max(maxRun, currentRun);
        } else {
            currentRun = 1;
        }
    }

    return maxRun;
}

function charPoolSize(pwd) {
    let size = 0;
    if (/[a-z]/.test(pwd)) size += 26;
    if (/[A-Z]/.test(pwd)) size += 26;
    if (/[0-9]/.test(pwd)) size += 10;
    if (/[^A-Za-z0-9]/.test(pwd)) size += SPECIAL_CHARS.length;
    return Math.max(size, 1);
}

function humanTime(seconds) {
    if (!Number.isFinite(seconds) || seconds <= 1) return "< 1 сек";
    if (seconds < 60) return `${Math.round(seconds)} сек`;
    if (seconds < 3600) return `${Math.round(seconds / 60)} мин`;
    if (seconds < 86400) return `${Math.round(seconds / 3600)} ч`;
    if (seconds < 31536000) return `${Math.round(seconds / 86400)} дн`;

    const years = seconds / 31536000;
    if (years > 100) return "> 100 лет";
    if (years < 1000) return `${Math.round(years)} лет`;
    if (years < 1e6) return `${(years / 1e3).toFixed(1)} тыс. лет`;
    return `${(years / 1e6).toFixed(1)} млн лет`;
}

function analyzePassword(val = null) {
    const pwd = val || document.getElementById("checkInput").value;
    const bar = document.getElementById("bar");
    const text = document.getElementById("strengthText");
    const timeText = document.getElementById("timeText");
    const list = document.getElementById("feedbackList");

    let tips = [];

    if (!pwd) {
        bar.style.width = "0%";
        text.innerText = "Пусто";
        text.style.color = "";
        timeText.innerText = "—";
        list.innerHTML = "";
        return;
    }

    const normalized = normalizeForDictionary(pwd);
    const lowerPwd = pwd.toLowerCase();
    const hasCommonRoot = COMMON_ROOTS.some((root) => normalized.includes(root));
    const exactCommon = BLACKLIST.has(lowerPwd) || BLACKLIST.has(normalized);
    const belowMinimum = pwd.length < 8;
    const yearSuffix = /(19|20)\d{2}$/.test(pwd);
    const repeated = /(.)\1{2,}/.test(pwd);
    const maxRepeatRun = longestRepeatRun(pwd);
    const keyboard = hasKeyboardPattern(pwd);
    const sequential = hasSequentialRuns(pwd);
    const uniqueRatio = (new Set(pwd.split(""))).size / pwd.length;
    const hasLower = /[a-z]/.test(pwd);
    const hasUpper = /[A-Z]/.test(pwd);
    const hasDigit = /[0-9]/.test(pwd);
    const hasSpecial = /[^A-Za-z0-9]/.test(pwd);

    let score = 0;
    if (pwd.length >= 8) score += 15;
    if (pwd.length >= 12) score += 20;
    if (pwd.length >= 16) score += 15;
    if (hasUpper) score += 10;
    if (hasLower) score += 10;
    if (hasDigit) score += 10;
    if (hasSpecial) score += 10;
    if (uniqueRatio > 0.7) score += 10;

    if (belowMinimum) {
        score = Math.min(score, 10);
        tips.push("Критично: пароль короче 8 символов");
    }
    if (!hasLower) {
        score -= 18;
        tips.push("Добавьте хотя бы одну строчную букву");
    }
    if (!hasUpper) {
        score -= 18;
        tips.push("Добавьте хотя бы одну заглавную букву");
    }
    if (!hasDigit) {
        score -= 18;
        tips.push("Добавьте хотя бы одну цифру");
    }
    if (!hasSpecial) {
        score -= 10;
        tips.push("Для повышения стойкости добавьте символ");
    }
    if (exactCommon) {
        score = 0;
        tips.push("Критично: пароль найден в базе из 10 000 популярных паролей");
    }
    if (hasCommonRoot) {
        tips.push("Предупреждение: используется слишком распространенная основа пароля");
    }
    if (yearSuffix) {
        tips.push("Предупреждение: год в конце пароля легко угадывается");
    }
    if (repeated) {
        tips.push("Предупреждение: обнаружены повторяющиеся символы");
    }
    if (maxRepeatRun >= 6) {
        tips.push("Предупреждение: слишком длинная серия одинаковых символов");
    }
    if (keyboard || sequential) {
        tips.push("Предупреждение: обнаружены предсказуемые последовательности вроде 12345 или asdf");
    }
    if (uniqueRatio < 0.55) {
        tips.push("Предупреждение: в пароле мало уникальных символов");
    }

    score = Math.max(0, Math.min(100, score));

    let state;
    if (score < 25) state = { c: "#ef4444", t: "Критический" };
    else if (score < 45) state = { c: "#f97316", t: "Слабый" };
    else if (score < 65) state = { c: "#eab308", t: "Средний" };
    else if (score < 85) state = { c: "#84cc16", t: "Надежный" };
    else state = { c: "#22c55e", t: "Очень надежный" };

    const pool = charPoolSize(pwd);
    let guessSpace = Math.pow(pool, pwd.length);

    if (exactCommon) guessSpace = 1;
    else {
        if (hasCommonRoot) guessSpace /= 1e4;
        if (keyboard || sequential) guessSpace /= 1e5;
        if (yearSuffix) guessSpace /= 100;
        if (repeated) guessSpace /= 1e4;
        if (maxRepeatRun >= 6) guessSpace /= Math.pow(10, Math.min(maxRepeatRun, 12));
        if (uniqueRatio < 0.4) guessSpace /= 1e6;
        if (uniqueRatio < 0.25) guessSpace /= 1e8;
        if (!hasLower || !hasUpper || !hasDigit) guessSpace /= 100;

        if (score < 25) {
            guessSpace = Math.min(guessSpace, BRUTE_FORCE_GUESSES_PER_SECOND * 60);
        } else if (score < 45) {
            guessSpace = Math.min(guessSpace, BRUTE_FORCE_GUESSES_PER_SECOND * 3600);
        } else if (score < 65) {
            guessSpace = Math.min(guessSpace, BRUTE_FORCE_GUESSES_PER_SECOND * 86400 * 30);
        }
    }

    const crackSeconds = Math.max(guessSpace / BRUTE_FORCE_GUESSES_PER_SECOND, 0.5);

    bar.style.width = `${score}%`;
    bar.style.backgroundColor = state.c;
    text.innerText = `${state.t} (${score}/100)`;
    text.style.color = state.c;
    timeText.innerText = `~ ${humanTime(crackSeconds)}`;

    if (!tips.length) {
        tips.push("Серьезных типовых уязвимостей не обнаружено");
    }

    list.innerHTML = tips.map((tip) => `<li>${tip}</li>`).join("");
}

function copyPass() {
    const res = document.getElementById("genResult");
    if (!res.value) return;

    if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(res.value).then(() => alert("Пароль скопирован"));
        return;
    }

    res.select();
    document.execCommand("copy");
    alert("Пароль скопирован");
}

function toggleView() {
    const inp = document.getElementById("checkInput");
    inp.type = inp.type === "password" ? "text" : "password";
}
