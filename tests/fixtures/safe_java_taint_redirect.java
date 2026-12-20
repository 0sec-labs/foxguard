import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.net.URI;
import java.util.Map;
import java.util.Set;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.ModelAndView;

class RedirectSafe {
    private static final Set<String> ALLOWED_TARGETS = Set.of("/home", "/account");
    private static final Map<String, String> TARGETS = Map.of("home", "/home");

    void fixedTarget(HttpServletResponse response) throws Exception {
        response.sendRedirect("/home");
    }

    // Allow-list check that leaves the method when it fails.
    void earlyExitAllowList(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String next = request.getParameter("next");
        if (!ALLOWED_TARGETS.contains(next)) {
            response.sendError(400);
            return;
        }
        response.sendRedirect(next);
    }

    // Allow-list check that encloses the redirect.
    void enclosingAllowList(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String next = request.getParameter("next");
        if (ALLOWED_TARGETS.contains(next)) {
            response.sendRedirect(next);
        }
    }

    String viewWithAllowList(@RequestParam String url) {
        if (url == null || !ALLOWED_TARGETS.contains(url)) {
            throw new IllegalArgumentException("bad target");
        }
        return "redirect:" + url;
    }

    // Lookup: the redirect target never comes from the request.
    void lookup(HttpServletRequest request, HttpServletResponse response) throws Exception {
        response.sendRedirect(TARGETS.get("home"));
    }

    // Tainted value replaced by a constant before use.
    void replaced(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String next = request.getParameter("next");
        next = "/home";
        response.sendRedirect(next);
    }

    // A view name that is not a redirect, and a non-Location header.
    ModelAndView plainView(@RequestParam String page) {
        return new ModelAndView("static-page");
    }

    ResponseEntity<Void> otherHeader(@RequestParam String etag) {
        return ResponseEntity.status(HttpStatus.OK).header("ETag", etag).build();
    }

    ResponseEntity<Void> fixedLocation() {
        return ResponseEntity.status(HttpStatus.FOUND).location(URI.create("/home")).build();
    }

    String returnedFixedRedirect() {
        return "redirect:/home";
    }
}
