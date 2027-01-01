import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.net.URI;
import java.util.Set;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.ModelAndView;
import org.springframework.web.servlet.view.RedirectView;

class RedirectVulnerable {
    private static final Set<String> ALLOWED_HOSTS = Set.of("example.com");

    void sendRedirect(HttpServletRequest request, HttpServletResponse response) throws Exception {
        response.sendRedirect(request.getParameter("next"));
    }

    void viaLocal(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String next = request.getParameter("next");
        response.sendRedirect(next);
    }

    String redirectView(@RequestParam String url) {
        return "redirect:" + url;
    }

    ModelAndView modelAndView(@RequestParam String url) {
        return new ModelAndView("redirect:" + url);
    }

    RedirectView redirectViewObject(@RequestParam String url) {
        return new RedirectView(url);
    }

    ResponseEntity<Void> locationHeader(@RequestParam String url) {
        return ResponseEntity.status(HttpStatus.FOUND).header("Location", url).build();
    }

    ResponseEntity<Void> locationSetter(@RequestParam String url) {
        return ResponseEntity.status(HttpStatus.FOUND).location(URI.create(url)).build();
    }

    void locationOnResponse(HttpServletRequest request, HttpServletResponse response) {
        response.setStatus(302);
        response.setHeader("Location", request.getParameter("to"));
    }

    // UNSAFE TWIN of the allow-list guard: checked on a DIFFERENT variable.
    void checkedOtherVariable(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String host = request.getParameter("host");
        String next = request.getParameter("next");
        if (!ALLOWED_HOSTS.contains(host)) {
            return;
        }
        response.sendRedirect(next);
    }

    // UNSAFE TWIN: check that does not leave (it logs and carries on).
    void checkWithoutExit(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String next = request.getParameter("next");
        if (!ALLOWED_HOSTS.contains(next)) {
            System.err.println("suspicious redirect");
        }
        response.sendRedirect(next);
    }

    // UNSAFE TWIN: the check sits on one branch only.
    void checkInBranch(HttpServletRequest request, HttpServletResponse response, boolean strict) throws Exception {
        String next = request.getParameter("next");
        if (strict) {
            if (!ALLOWED_HOSTS.contains(next)) {
                return;
            }
        }
        response.sendRedirect(next);
    }

    // UNSAFE TWIN: the check comes after the redirect.
    void checkTooLate(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String next = request.getParameter("next");
        response.sendRedirect(next);
        if (!ALLOWED_HOSTS.contains(next)) {
            return;
        }
    }

    // UNSAFE TWIN: the checked value is replaced by a raw one afterwards.
    void reassignedAfterCheck(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String next = request.getParameter("next");
        if (!ALLOWED_HOSTS.contains(next)) {
            return;
        }
        next = request.getParameter("other");
        response.sendRedirect(next);
    }

    // UNSAFE TWIN: contains() on something that is not an allow-list.
    void containsOnNonAllowList(HttpServletRequest request, HttpServletResponse response, java.util.List<String> seen) throws Exception {
        String next = request.getParameter("next");
        if (!seen.contains(next)) {
            return;
        }
        response.sendRedirect(next);
    }

    // UNSAFE TWIN: prefix tests are not an allow-list ("//evil.example").
    void prefixCheck(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String next = request.getParameter("next");
        if (!next.startsWith("/")) {
            return;
        }
        response.sendRedirect(next);
    }

    // UNSAFE TWIN: only part of the target is checked.
    String partlyChecked(@RequestParam String host, @RequestParam String path) {
        if (!ALLOWED_HOSTS.contains(host)) {
            return "redirect:/error";
        }
        return "redirect:https://" + host + path;
    }

    // UNSAFE TWIN: the request value reaches the sink directly, so no
    // variable check can cover it.
    void inlineSource(HttpServletRequest request, HttpServletResponse response) throws Exception {
        if (!ALLOWED_HOSTS.contains(request.getParameter("next"))) {
            return;
        }
        response.sendRedirect(request.getParameter("next"));
    }

    // UNSAFE TWIN: local collection named `allowed` built from request data.
    void allowedBuiltFromRequest(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String next = request.getParameter("next");
        java.util.Set<String> allowed = new java.util.HashSet<>();
        allowed.add(request.getParameter("allow"));
        if (!allowed.contains(next)) {
            return;
        }
        response.sendRedirect(next);
    }

    // UNSAFE TWIN: inline Set.of(...) containing request data instead of literals.
    void inlineTaintedAllowList(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String next = request.getParameter("next");
        if (!Set.of(request.getParameter("allow")).contains(next)) {
            return;
        }
        response.sendRedirect(next);
    }

    // UNSAFE TWIN: caller-controlled parameter named `trusted`.
    void trustedParameter(HttpServletRequest request, HttpServletResponse response, Set<String> trusted) throws Exception {
        String next = request.getParameter("next");
        if (!trusted.contains(next)) {
            return;
        }
        response.sendRedirect(next);
    }
}
