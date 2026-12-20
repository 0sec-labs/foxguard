import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;
import javax.naming.Context;
import javax.naming.NamingException;
import javax.servlet.http.HttpServletRequest;

// Each method carries a check that looks like a guard but does not dominate the
// lookup or does not pin the name, so each one must still be reported.
class JndiUnsafeTwin {
    private static final Set<String> FIXED = Set.of("jdbc/orders");
    private static final Set<String> GROWING = new HashSet<>(Arrays.asList("jdbc/orders"));

    // The rejected name is only logged; execution continues to the lookup.
    Object guardDoesNotLeave(HttpServletRequest request, Context ctx) throws NamingException {
        String name = request.getParameter("ds");
        if (!FIXED.contains(name)) {
            System.err.println("unexpected name");
        }
        return ctx.lookup(name);
    }

    // A different variable is checked.
    Object otherVariableChecked(HttpServletRequest request, Context ctx, String known) throws NamingException {
        String name = request.getParameter("ds");
        if (!FIXED.contains(known)) {
            throw new IllegalArgumentException();
        }
        return ctx.lookup(name);
    }

    // The allow-list is a parameter, not a fixed collection.
    Object allowListFromCaller(HttpServletRequest request, Context ctx, Set<String> allowed) throws NamingException {
        String name = request.getParameter("ds");
        if (!allowed.contains(name)) {
            throw new IllegalArgumentException();
        }
        return ctx.lookup(name);
    }

    // The allow-list can grow from request data.
    Object allowListIsMutated(HttpServletRequest request, Context ctx) throws NamingException {
        String name = request.getParameter("ds");
        GROWING.add(request.getParameter("extra"));
        if (!GROWING.contains(name)) {
            throw new IllegalArgumentException();
        }
        return ctx.lookup(name);
    }

    // A scheme alone does not pin the host.
    Object schemeOnlyPrefix(HttpServletRequest request, Context ctx) throws NamingException {
        String name = request.getParameter("ds");
        if (!name.startsWith("ldap://")) {
            throw new IllegalArgumentException();
        }
        return ctx.lookup(name);
    }

    // The prefix is not a constant.
    Object variablePrefix(HttpServletRequest request, Context ctx, String prefix) throws NamingException {
        String name = request.getParameter("ds");
        if (!name.startsWith(prefix)) {
            throw new IllegalArgumentException();
        }
        return ctx.lookup(name);
    }

    // The name changes after the check.
    Object reassignedAfterCheck(HttpServletRequest request, Context ctx) throws NamingException {
        String name = request.getParameter("ds");
        if (!FIXED.contains(name)) {
            throw new IllegalArgumentException();
        }
        name = name + request.getParameter("suffix");
        return ctx.lookup(name);
    }

    // The check selects a branch that does not contain the lookup.
    Object lookupOutsideCheckedBranch(HttpServletRequest request, Context ctx) throws NamingException {
        String name = request.getParameter("ds");
        if (FIXED.contains(name)) {
            System.out.println("known");
        }
        return ctx.lookup(name);
    }

    // The lookup is in the branch where the allow-list did NOT match.
    Object lookupInRejectedBranch(HttpServletRequest request, Context ctx) throws NamingException {
        String name = request.getParameter("ds");
        if (FIXED.contains(name)) {
            return null;
        } else {
            return ctx.lookup(name);
        }
    }

    // `||` lets the branch run without the check.
    Object disjunctionInCondition(HttpServletRequest request, Context ctx, boolean admin) throws NamingException {
        String name = request.getParameter("ds");
        if (FIXED.contains(name) || admin) {
            return ctx.lookup(name);
        }
        return null;
    }

    // The jump is conditional, so the lookup can still be reached.
    Object conditionalJump(HttpServletRequest request, Context ctx, boolean strict) throws NamingException {
        String name = request.getParameter("ds");
        if (!FIXED.contains(name)) {
            if (strict) {
                throw new IllegalArgumentException();
            }
        }
        return ctx.lookup(name);
    }
}
