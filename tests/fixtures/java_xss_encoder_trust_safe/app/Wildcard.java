package app;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import org.owasp.encoder.*;

// A library wildcard import with no project class of that name stays trusted.
public class Wildcard {
    void libraryWildcard(HttpServletRequest request, HttpServletResponse response) throws Exception {
        response.getWriter().println(Encode.forHtml(request.getParameter("a")));
    }
}
