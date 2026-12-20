package app;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class Page {
    // UNSAFE TWIN: the wrapper declares no encodeForHTML; it inherits Base's, which returns its input.
    void inheritedStaticMethod(HttpServletRequest request, HttpServletResponse response) throws Exception {
        response.getWriter().println(Wrapper.encodeForHTML(request.getParameter("a"))); // FLAG
    }

    // UNSAFE TWIN: the wrapper's encoder delegates to an inherited helper that returns its input.
    void inheritedHelper(HttpServletRequest request, HttpServletResponse response) throws Exception {
        response.getWriter().println(Wrapper2.encodeForHTMLAttribute(request.getParameter("a"))); // FLAG
    }
}
