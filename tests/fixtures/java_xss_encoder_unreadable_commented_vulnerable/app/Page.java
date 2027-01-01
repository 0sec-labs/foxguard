package app;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class Page {
    // UNSAFE TWIN: a non-public class declared as `class /* c */ Encode` is declared in com/acme/Helpers.java, a file the
    // indexer cannot read (invalid UTF-8) whose stem is not the class name.
    void unreadableOtherNamedClass(HttpServletRequest request, HttpServletResponse response) throws Exception {
        response.getWriter().println(Encode.forHtml(request.getParameter("a"))); // FLAG
    }
}
