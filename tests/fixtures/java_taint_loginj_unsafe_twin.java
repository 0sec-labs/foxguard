import javax.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

// Each method applies something that looks like a neutraliser but leaves CR or
// LF (or the raw value) reachable, so each one must still be reported.
class LogInjectionUnsafeTwin {
    private static final Logger log = LoggerFactory.getLogger(LogInjectionUnsafeTwin.class);

    // Only LF is removed.
    void onlyLf(HttpServletRequest request) {
        log.info("user " + request.getParameter("user").replace("\n", ""));
    }

    // Only CR is removed.
    void onlyCr(HttpServletRequest request) {
        log.info("user " + request.getParameter("user").replaceAll("\r", ""));
    }

    // The CRLF pair is removed but a lone LF or CR survives.
    void sequenceOnly(HttpServletRequest request) {
        log.info("user " + request.getParameter("user").replaceAll("\r\n", ""));
    }

    // Replaces a backslash followed by n, not a line feed.
    void literalBackslash(HttpServletRequest request) {
        log.info("user " + request.getParameter("user").replace("\\n", "").replace("\\r", ""));
    }

    // The replacement puts a line break back.
    void replacementReintroduces(HttpServletRequest request) {
        log.info("user " + request.getParameter("user").replaceAll("[\r\n]", "\n"));
    }

    // Unrelated replacement.
    void unrelatedReplace(HttpServletRequest request) {
        log.info("user " + request.getParameter("user").replaceAll("a", "b"));
    }

    // A negated class removes everything except the listed characters, so it
    // keeps CR and LF here; it is not read as a neutraliser.
    void negatedClass(HttpServletRequest request) {
        log.info("user " + request.getParameter("user").replaceAll("[^\r\n]", ""));
    }

    // HTML encoding leaves CR and LF alone.
    void htmlEncoding(HttpServletRequest request, org.owasp.esapi.Encoder encoder) {
        log.info("user " + encoder.encodeForHTML(request.getParameter("user")));
    }

    // A helper with the documented name, defined here, that does not neutralise.
    void weakLocalHelper(HttpServletRequest request) {
        log.info("user " + sanitizeForLog(request.getParameter("user")));
    }

    static String sanitizeForLog(String value) {
        return value.trim();
    }

    // The neutralised copy is logged, the raw value is logged as well.
    void rawValueStillLogged(HttpServletRequest request) {
        String raw = request.getParameter("user");
        String clean = raw.replaceAll("[\r\n]", "_");
        log.info("user " + clean);
        log.warn("raw " + raw);
    }

    // Neutralised on one branch only.
    void conditionalNeutralising(HttpServletRequest request, boolean strict) {
        String user = request.getParameter("user");
        if (strict) {
            user = user.replaceAll("[\r\n]", "_");
        }
        log.info("user " + user);
    }
}
