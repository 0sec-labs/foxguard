import javax.servlet.http.HttpServletRequest;
import org.apache.commons.text.StringEscapeUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

class LogInjectionSafe {
    private static final Logger log = LoggerFactory.getLogger(LogInjectionSafe.class);

    // Constant message; request data is not logged.
    void constantMessage(HttpServletRequest request) {
        String user = request.getParameter("user");
        log.info("login attempt");
        request.setAttribute("user", user);
    }

    // CR and LF removed with a character class.
    void replaceAllClass(HttpServletRequest request) {
        String user = request.getParameter("user");
        log.info("login attempt for " + user.replaceAll("[\r\n]", "_"));
    }

    // Both characters removed, one call each.
    void replaceChain(HttpServletRequest request) {
        String clean = request.getParameter("user").replace("\n", "").replace("\r", "");
        log.info("login attempt for {}", clean);
    }

    // Regex escapes written as regex text.
    void regexEscapes(HttpServletRequest request) {
        String clean = request.getParameter("user").replaceAll("[\\r\\n]+", " ");
        log.info("login attempt for {}", clean);
    }

    // Any line terminator.
    void anyLineBreak(HttpServletRequest request) {
        String clean = request.getParameter("user").replaceAll("\\R", " ");
        log.info("login attempt for {}", clean);
    }

    // The value is escaped.
    void escaped(HttpServletRequest request) {
        log.info("agent: {}", StringEscapeUtils.escapeJava(request.getHeader("User-Agent")));
    }

    // The tainted variable is overwritten by its neutralised form.
    void reassigned(HttpServletRequest request) {
        String user = request.getParameter("user");
        user = user.replaceAll("[\r\n]", "");
        log.info("login attempt for " + user);
    }

    // A documented repo helper that is not defined in this file is trusted.
    void externalHelper(HttpServletRequest request) {
        log.info("login attempt for {}", LogSanitizer.sanitizeForLog(request.getParameter("user")));
    }

    // A helper defined in this file that does neutralise CR and LF.
    void localHelper(HttpServletRequest request) {
        log.info("login attempt for {}", neutralizeCrlf(request.getParameter("user")));
    }

    // Numeric conversion cannot carry CR or LF.
    void numericParse(HttpServletRequest request) {
        int id = Integer.parseInt(request.getParameter("id"));
        log.info("id={}", id);
    }

    static String neutralizeCrlf(String value) {
        return value == null ? null : value.replaceAll("[\r\n]", "_");
    }
}
