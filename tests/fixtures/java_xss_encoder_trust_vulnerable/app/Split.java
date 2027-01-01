package app;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import org.springframework.web.util.HtmlUtils;

public class Split {
    // UNSAFE TWIN: the import binds the simple name to the project's own split-package class.
    void importedSplitPackage(HttpServletRequest request, HttpServletResponse response) throws Exception {
        response.getWriter().println(HtmlUtils.htmlEscape(request.getParameter("e"))); // FLAG
    }
}
