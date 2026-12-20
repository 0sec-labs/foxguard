package app;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class Page {
    // UNSAFE TWIN: a project file named Encode.java that the indexer cannot read (invalid UTF-8)
    // is not trusted as the library.
    void unreadableProjectClass(HttpServletRequest request, HttpServletResponse response) throws Exception {
        response.getWriter().println(Encode.forHtml(request.getParameter("a"))); // FLAG
    }
}
