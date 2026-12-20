package app;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class Page {
    // UNSAFE TWIN: the same qualified class is declared in two files, so the index cannot say
    // which one this is.
    void duplicatedClass(HttpServletRequest request, HttpServletResponse response) throws Exception {
        response.getWriter().println(Encode.forHtml(request.getParameter("a"))); // FLAG
    }
}
