import com.sun.rowset.JdbcRowSetImpl;
import javax.naming.Context;
import javax.naming.InitialContext;
import javax.naming.NamingException;
import javax.naming.directory.DirContext;
import javax.naming.ldap.LdapContext;
import javax.servlet.http.HttpServletRequest;
import org.springframework.web.bind.annotation.RequestParam;

class JndiVulnerable {
    Object directLookup(HttpServletRequest request) throws NamingException {
        return new InitialContext().lookup(request.getParameter("name"));
    }

    Object viaLocal(HttpServletRequest request, Context ctx) throws NamingException {
        String name = request.getParameter("name");
        return ctx.lookup(name);
    }

    Object springParameter(@RequestParam String resource, DirContext dir) throws NamingException {
        return dir.lookup(resource);
    }

    Object ldapContext(HttpServletRequest req, LdapContext ldap) throws NamingException {
        return ldap.lookup(req.getHeader("X-Resource"));
    }

    // A constant prefix concatenated in front is not a check of the whole name.
    Object concatenatedPrefix(HttpServletRequest request, Context ctx) throws NamingException {
        String name = request.getParameter("ds");
        return ctx.lookup("java:comp/env/" + name);
    }

    void rowSet(HttpServletRequest request) throws Exception {
        JdbcRowSetImpl rowSet = new JdbcRowSetImpl();
        rowSet.setDataSourceName(request.getParameter("ds"));
        rowSet.execute();
    }
}
