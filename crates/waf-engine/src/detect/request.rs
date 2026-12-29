//! Phát hiện dựa trên đường dẫn, tệp tải lên, client và giao thức.

use super::{rx, Hit};
use crate::extract::UploadedFile;

pub fn sensitive_path(path: &str) -> Option<Hit> {
    let p = path.to_ascii_lowercase();
    let (s, id) = if rx!(r"/\.(?:git|svn|hg|bzr|cvs)(?:/|$)|/\.env(?:$|[./_-])|/\.(?:aws|ssh|docker|kube|azure)/|/\.(?:htpasswd|htaccess|netrc|npmrc|pgpass|bash_history|mysql_history|ds_store|dockercfg|vscode/|idea/)|/id_(?:rsa|dsa|ed25519)(?:$|\.)").is_match(&p) {
        (92, "FILE-DOTFILE")
    } else if rx!(r"/wp-config(?:\.php)?[.~_-]\w*|/(?:config|configuration|settings|database|db|parameters|credentials|secrets?)\.(?:bak|old|orig|save|swp|inc|yml|ya?ml|ini|php[~.]\w*)$|\.(?:sql|mdb|sqlite3?|dump)(?:\.(?:gz|zip|bz2|tar))?$|/(?:web|app)\.config$|/web-inf/|/meta-inf/").is_match(&p) {
        (84, "FILE-CONFIG")
    } else if rx!(r"\.(?:bak|old|orig|save|swp|swo|backup|copy|tmp)$|[\w)]~$|/(?:backup|www|wwwroot|site|htdocs|public_html|db|dump)\.(?:zip|tar(?:\.gz)?|tgz|rar|7z|gz)$").is_match(&p) {
        (72, "FILE-BACKUP")
    } else if rx!(r"/vendor/phpunit/|/eval-stdin\.php|/cgi-bin/.*(?:\.\.|%|/bin/|\.sh$|\.cgi\?)|/actuator/(?:env|heapdump|gateway|jolokia|shutdown|mappings)|/server-(?:status|info)$|/_ignition/execute-solution|/(?:php-?my-?admin|pma|myadmin|adminer)[\w.-]*(?:/|\.php|$)|/manager/html|/jmx-console|/invoker/|/solr/admin|/hnap1|/boaform|/setup\.cgi|/phpinfo\.php|/_profiler/|/wls-wsat/|/console/(?:css|images)/|/(?:c99|r57|shell|cmd|wso|webshell|b374k|alfa)\.(?:php|jsp|aspx?)").is_match(&p) {
        (80, "FILE-ADMIN")
    } else {
        return None;
    };
    Some(Hit::new(s, id, "Dò tìm tệp hoặc trang quản trị nhạy cảm"))
}

pub fn upload(f: &UploadedFile) -> Option<Hit> {
    let name = f.filename.to_ascii_lowercase();
    let name = name
        .split(['\0', ';'])
        .next()
        .unwrap_or("")
        .trim_end_matches(['.', ' ', '/']);
    if name.contains("../") || name.contains("..\\") {
        return Some(Hit::new(90, "UPLOAD-TRAVERSAL", "Tên tệp chứa đường dẫn"));
    }
    let head = f.head.to_ascii_lowercase();
    let script = rx!(r"<\?php|<\?=|<%@|<%\s*(?:eval|execute|response|request|runtime|string|java)|<jsp:|runtime\.getruntime|language\s*=\s*.?(?:php|vbscript|jscript|c#)").is_match(&head);
    let danger = rx!(r"\.(?:php\d?|phtml|pht|phar|phps|inc|jspx?|jspf|jsw|jsv|war|aspx?|ashx|asmx|asa|cer|cdx|cgi|cfm|shtml?|htaccess|user\.ini|config)$").is_match(name) || name.starts_with(".htaccess");
    if script {
        return Some(Hit::new(
            if danger { 98 } else { 88 },
            "UPLOAD-WEBSHELL",
            "Tệp tải lên chứa mã phía máy chủ",
        ));
    }
    if danger {
        return Some(Hit::new(
            86,
            "UPLOAD-EXTENSION",
            "Phần mở rộng tệp thực thi được",
        ));
    }
    if rx!(r"\.(?:php\d?|phtml|jspx?|aspx?|cgi|phar)\.").is_match(name) {
        return Some(Hit::new(76, "UPLOAD-DOUBLE-EXT", "Tệp có phần mở rộng kép"));
    }
    if name.ends_with(".svg") && rx!(r"<script|\son\w+\s*=|<!entity|javascript:").is_match(&head) {
        return Some(Hit::new(80, "UPLOAD-SVG", "SVG chứa mã thực thi"));
    }
    None
}

pub fn scanner(ua: &str) -> Option<Hit> {
    let u = ua.to_ascii_lowercase();
    if rx!(r"sqlmap|nikto|nmap|masscan|nuclei|acunetix|nessus|openvas|wpscan|dirbuster|dirb\b|gobuster|feroxbuster|ffuf|\bhydra\b|zgrab|w3af|arachni|\bhavij|netsparker|invicti|appscan|webinspect|burp(?:suite|collaborator)?|jaeles|xray|joomscan|commix|\bzmeu\b|morfeus|whatweb|paros|fimap|skipfish|wfuzz|absinthe|pangolin|qualys|detectify|vega/|owasp").is_match(&u) {
        return Some(Hit::new(88, "BOT-SCANNER", "Công cụ quét lỗ hổng"));
    }
    None
}

/// Tên miền thu thập tương tác ngoài băng của công cụ tấn công.
pub fn oast(v: &str) -> Option<Hit> {
    if v.len() > 8192 {
        return None;
    }
    rx!(r"(?i)\.(?:burpcollaborator\.net|oastify\.com|interact\.sh|interactsh\.com|oast\.(?:pro|live|site|online|fun|me)|dnslog\.cn|ceye\.io|requestbin\.net|pipedream\.net|bxss\.me|xss\.ht|r87\.me)\b")
        .is_match(v)
        .then(|| Hit::new(90, "BOT-OAST", "Tên miền kiểm thử tấn công ngoài băng"))
}

pub fn method(m: &str) -> Option<Hit> {
    matches!(
        m.to_ascii_uppercase().as_str(),
        "TRACE" | "TRACK" | "DEBUG" | "CONNECT"
    )
    .then(|| Hit::new(80, "PROTO-METHOD", "Phương thức HTTP nguy hiểm"))
}

/// Gợi ý client tự động; chỉ dùng để quyết định thử thách, không chặn.
pub fn looks_automated(ua: &str, has_accept: bool, has_accept_language: bool) -> bool {
    let u = ua.to_ascii_lowercase();
    if u.is_empty() || rx!(r"curl/|wget/|python|go-http|java/|okhttp|libwww|scrapy|httpclient|axios|node-fetch|undici|headless|phantom|selenium|puppeteer|playwright|aiohttp|ruby|perl|guzzle").is_match(&u) {
        return true;
    }
    u.contains("mozilla/")
        && !rx!(r"bot|crawl|spider|facebookexternalhit|zalo").is_match(&u)
        && !(has_accept && has_accept_language)
}

/// Bot khai báo mục đích thu thập dữ liệu cho AI. Trả về tên khớp.
pub fn ai_crawler(ua: &str) -> Option<String> {
    rx!(r"(?i)gptbot|chatgpt-user|oai-searchbot|claudebot|claude-web|claude-user|claude-searchbot|anthropic-ai|ccbot|bytespider|google-cloudvertexbot|perplexitybot|perplexity-user|amazonbot|meta-externalagent|meta-externalfetcher|cohere-ai|cohere-training-data-crawler|diffbot|ai2bot|omgili|omgilibot|youbot|petalbot|imagesiftbot|timpibot|mistralai-user|duckassistbot|friendlycrawler|img2dataset|pangubot|kangaroo bot")
        .find(ua)
        .map(|m| m.as_str().to_owned())
}

/// Bot SEO và thu thập nội dung hàng loạt.
pub fn scraper(ua: &str) -> Option<String> {
    rx!(r"(?i)ahrefsbot|ahrefssiteaudit|semrushbot|siteauditbot|mj12bot|dotbot|blexbot|dataforseobot|serpstatbot|zoominfobot|barkrowler|megaindex|seokicks|linkpadbot|screaming frog|httrack|webcopier|teleport pro|webzip|scrapy|python-scrapy|sitesucker|webreaper|heritrix|nutch")
        .find(ua)
        .map(|m| m.as_str().to_owned())
}

/// Bot tìm kiếm mà User-Agent tự xưng: tên và các hậu tố DNS ngược do nhà cung cấp công bố.
/// Chỉ thêm bot có hậu tố chắc chắn: sai hậu tố là chặn nhầm bot thật.
pub fn search_bot(ua: &str) -> Option<(&'static str, &'static [&'static str])> {
    let u = ua.to_ascii_lowercase();
    const BOTS: &[(&str, &str, &[&str])] = &[
        ("googlebot", "Googlebot", &[".googlebot.com", ".google.com"]),
        ("bingbot", "Bingbot", &[".search.msn.com"]),
        ("applebot", "Applebot", &[".applebot.apple.com"]),
        (
            "yandexbot",
            "YandexBot",
            &[".yandex.ru", ".yandex.net", ".yandex.com"],
        ),
        ("baiduspider", "Baiduspider", &[".baidu.com", ".baidu.jp"]),
    ];
    BOTS.iter().find(|b| u.contains(b.0)).map(|b| (b.1, b.2))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bots() {
        let chrome =
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126 Safari/537.36";
        assert_eq!(
            ai_crawler("Mozilla/5.0; compatible; GPTBot/1.2").as_deref(),
            Some("GPTBot")
        );
        assert!(scraper("Mozilla/5.0 (compatible; AhrefsBot/7.0)").is_some());
        assert!(search_bot("Mozilla/5.0 (compatible; Googlebot/2.1)").is_some());
        assert!(
            ai_crawler(chrome).is_none()
                && scraper(chrome).is_none()
                && search_bot(chrome).is_none()
        );
    }

    #[test]
    fn paths_and_uploads() {
        for p in [
            "/.git/config",
            "/.env",
            "/wp-config.php.bak",
            "/backup.zip",
            "/actuator/heapdump",
            "/phpmyadmin/index.php",
            "/db.sql",
        ] {
            assert!(sensitive_path(p).is_some_and(|h| h.confidence >= 70), "{p}");
        }
        for p in [
            "/",
            "/environment",
            "/github",
            "/.well-known/security.txt",
            "/blog/backup-guide",
            "/downloads/app.zip",
        ] {
            assert!(sensitive_path(p).is_none(), "{p}");
        }
        let f = |n: &str, h: &str| {
            upload(&UploadedFile {
                field: "f".into(),
                filename: n.into(),
                head: h.into(),
            })
            .map_or(0, |h| h.confidence)
        };
        assert!(
            f("a.php", "") >= 70
                && f("a.jpg", "<?php eval()") >= 70
                && f("a.php.jpg", "") >= 70
                && f("a.phtml.", "") >= 70
        );
        assert_eq!(f("ảnh nghỉ mát.jpg", "\u{FFFD}JFIF"), 0);
    }
}
