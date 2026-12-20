import java.util.logging.Level;
import javax.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.web.bind.annotation.RequestParam;

class LogInjectionVulnerable {
    private static final Logger log = LoggerFactory.getLogger(LogInjectionVulnerable.class);
    private static final java.util.logging.Logger JUL = java.util.logging.Logger.getLogger("app");

    void concatenated(HttpServletRequest request) {
        log.info("login attempt for " + request.getParameter("user"));
    }

    // Parameterised logging does not neutralise CR and LF.
    void parameterised(HttpServletRequest request) {
        String user = request.getParameter("user");
        log.warn("login attempt for {}", user);
    }

    void springParameter(@RequestParam String search) {
        log.debug(String.format("search=%s", search));
    }

    void javaUtilLogging(HttpServletRequest req) {
        String agent = req.getHeader("User-Agent");
        JUL.log(Level.INFO, "agent: " + agent);
    }

    void withException(HttpServletRequest request) {
        try {
            Integer.parseInt("x");
        } catch (NumberFormatException e) {
            log.error("bad request from " + request.getHeader("X-Forwarded-For"), e);
        }
    }
}
