import java.io.InputStream;
import java.io.ObjectInputFilter;
import java.io.ObjectInputStream;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.Constructor;
import org.yaml.snakeyaml.constructor.SafeConstructor;

// Every line marked FLAG must be reported by java/no-unsafe-deserialization.
class Streams {
    // A throw that does not look at the requested class proves nothing.
    static class UnrelatedThrowStream extends ObjectInputStream {
        private final boolean strict = false;

        UnrelatedThrowStream(InputStream in) throws java.io.IOException {
            super(in);
        }

        @Override
        protected Class<?> resolveClass(java.io.ObjectStreamClass desc)
                throws java.io.IOException, ClassNotFoundException {
            if (strict) {
                throw new java.io.InvalidClassException("strict mode", desc.getName());
            }
            return super.resolveClass(desc);
        }
    }

    // A denylist leaves every other class allowed.
    static class DenylistStream extends ObjectInputStream {
        DenylistStream(InputStream in) throws java.io.IOException {
            super(in);
        }

        @Override
        protected Class<?> resolveClass(java.io.ObjectStreamClass desc)
                throws java.io.IOException, ClassNotFoundException {
            if (desc.getName().equals("com.example.Evil")) {
                throw new java.io.InvalidClassException("denied", desc.getName());
            }
            return super.resolveClass(desc);
        }
    }

    // The check only runs for some classes; the others are returned unchecked.
    static class CheckAfterReturnStream extends ObjectInputStream {
        CheckAfterReturnStream(InputStream in) throws java.io.IOException {
            super(in);
        }

        @Override
        protected Class<?> resolveClass(java.io.ObjectStreamClass desc)
                throws java.io.IOException, ClassNotFoundException {
            if (desc.getName().startsWith("java.")) {
                return super.resolveClass(desc);
            }
            if (!desc.getName().startsWith("com.example.")) {
                throw new java.io.InvalidClassException("denied", desc.getName());
            }
            return super.resolveClass(desc);
        }
    }

    // Vacuous tests: every class passes.
    static class NullCheckStream extends ObjectInputStream {
        NullCheckStream(InputStream in) throws java.io.IOException {
            super(in);
        }

        @Override
        protected Class<?> resolveClass(java.io.ObjectStreamClass desc)
                throws java.io.IOException, ClassNotFoundException {
            if (desc.getName() != null) {
                return super.resolveClass(desc);
            }
            throw new java.io.InvalidClassException("denied", desc.getName());
        }
    }

    static class EmptyPrefixStream extends ObjectInputStream {
        EmptyPrefixStream(InputStream in) throws java.io.IOException {
            super(in);
        }

        @Override
        protected Class<?> resolveClass(java.io.ObjectStreamClass desc)
                throws java.io.IOException, ClassNotFoundException {
            if (!desc.getName().startsWith("")) {
                throw new java.io.InvalidClassException("denied", desc.getName());
            }
            return super.resolveClass(desc);
        }
    }

    Object nullCheck(InputStream in) throws Exception {
        return new NullCheckStream(in).readObject(); // FLAG
    }

    Object emptyPrefix(InputStream in) throws Exception {
        return new EmptyPrefixStream(in).readObject(); // FLAG
    }

    Object unrelatedThrow(InputStream in) throws Exception {
        return new UnrelatedThrowStream(in).readObject(); // FLAG
    }

    Object denylist(InputStream in) throws Exception {
        return new DenylistStream(in).readObject(); // FLAG
    }

    Object checkAfterReturn(InputStream in) throws Exception {
        return new CheckAfterReturnStream(in).readObject(); // FLAG
    }

    Object plain(InputStream in) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in);
        return ois.readObject(); // FLAG
    }

    // Subclass that does not check the class at all.
    static class PassThroughStream extends ObjectInputStream {
        PassThroughStream(InputStream in) throws java.io.IOException {
            super(in);
        }

        @Override
        protected Class<?> resolveClass(java.io.ObjectStreamClass desc)
                throws java.io.IOException, ClassNotFoundException {
            return super.resolveClass(desc);
        }
    }

    Object passThroughSubclass(InputStream in) throws Exception {
        return new PassThroughStream(in).readObject(); // FLAG
    }

    Object filterSetToNull(InputStream in) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in);
        ois.setObjectInputFilter(null);
        return ois.readObject(); // FLAG
    }

    Object filterOnAnotherStream(InputStream in, InputStream other) throws Exception {
        ObjectInputStream guarded = new ObjectInputStream(other);
        guarded.setObjectInputFilter(ObjectInputFilter.Config.createFilter("java.base/*;!*"));
        ObjectInputStream ois = new ObjectInputStream(in);
        return ois.readObject(); // FLAG
    }

    Object filterAllowsEverything(InputStream in) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in);
        ois.setObjectInputFilter(ObjectInputFilter.Config.createFilter("*"));
        return ois.readObject(); // FLAG
    }

    Object allowListWithoutRejectAll(InputStream in) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in);
        ois.setObjectInputFilter(ObjectInputFilter.Config.createFilter("java.base/*"));
        return ois.readObject(); // FLAG
    }

    Object catchAllFirst(InputStream in) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in);
        ois.setObjectInputFilter(ObjectInputFilter.Config.createFilter("*;!*"));
        return ois.readObject(); // FLAG
    }

    Object doubleStarFirst(InputStream in) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in);
        ois.setObjectInputFilter(ObjectInputFilter.Config.createFilter("**;!*"));
        return ois.readObject(); // FLAG
    }

    Object filterOnReplacedStream(InputStream first, InputStream in) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(first);
        ois.setObjectInputFilter(ObjectInputFilter.Config.createFilter("com.example.model.*;!*"));
        ois = new ObjectInputStream(in);
        return ois.readObject(); // FLAG
    }

    Object filterOnDiscardedStream(InputStream in) throws Exception {
        new ObjectInputStream(in)
                .setObjectInputFilter(ObjectInputFilter.Config.createFilter("com.example.model.*;!*"));
        ObjectInputStream ois = new ObjectInputStream(in);
        return ois.readObject(); // FLAG
    }

    // Java processes \u escapes before lexing: this pattern is "*;!*".
    Object unicodeEscapedCatchAll(InputStream in) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in);
        ois.setObjectInputFilter(ObjectInputFilter.Config.createFilter("\u002a;!*"));
        return ois.readObject(); // FLAG
    }

    Object octalEscapedCatchAll(InputStream in) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in);
        ois.setObjectInputFilter(ObjectInputFilter.Config.createFilter("\052;!*"));
        return ois.readObject(); // FLAG
    }

    Object filterOnReassignedParameter(ObjectInputStream ois, InputStream in) throws Exception {
        ois.setObjectInputFilter(ObjectInputFilter.Config.createFilter("com.example.model.*;!*"));
        ois = new ObjectInputStream(in);
        return ois.readObject(); // FLAG
    }

    Object opaqueFilter(InputStream in, ObjectInputFilter custom) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in);
        ois.setObjectInputFilter(custom);
        return ois.readObject(); // FLAG
    }

    Object lambdaFilterAllowsAll(InputStream in) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in);
        ois.setObjectInputFilter(info -> ObjectInputFilter.Status.ALLOWED);
        return ois.readObject(); // FLAG
    }

    Object acceptOnAPlainStream(InputStream in, Object allowAll) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in);
        ois.accept("*");
        return ois.readObject(); // FLAG
    }

    Object filterOnlyWhenAsked(InputStream in, boolean strict) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in);
        if (strict) {
            ois.setObjectInputFilter(ObjectInputFilter.Config.createFilter("java.base/*;!*"));
        }
        return ois.readObject(); // FLAG
    }

    Object filterAfterTheRead(InputStream in) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in);
        Object value = ois.readObject(); // FLAG
        ois.setObjectInputFilter(ObjectInputFilter.Config.createFilter("java.base/*;!*"));
        return value;
    }

    Object yamlDefault(String text) {
        Yaml yaml = new Yaml();
        return yaml.load(text); // FLAG
    }

    Object yamlLoadAs(String text) {
        return new Yaml().loadAs(text, Object.class); // FLAG
    }

    Object yamlLoadAll(String text) {
        Yaml yaml = new Yaml();
        return yaml.loadAll(text); // FLAG
    }

    Object yamlRootTypeOnly(String text) {
        Yaml yaml = new Yaml(new Constructor(Object.class));
        return yaml.load(text); // FLAG
    }

    Object yamlReassigned(String text) {
        Yaml yaml = new Yaml(new SafeConstructor());
        yaml = new Yaml();
        return yaml.load(text); // FLAG
    }

    // readUnshared reads the same untrusted stream as readObject.
    Object readUnsharedPlain(InputStream in) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in);
        return ois.readUnshared(); // FLAG
    }

    Object readUnsharedChained(InputStream in) throws Exception {
        return new ObjectInputStream(in).readUnshared(); // FLAG
    }

    // The stream is read here; a later method reuses the name for an unrelated type, which must
    // not hide this read.
    Object shadowedByALaterLocal(InputStream in) throws Exception {
        ObjectInputStream feed = new ObjectInputStream(in);
        return feed.readObject(); // FLAG
    }

    Object laterMethodReusesTheName(Holder h) {
        Holder feed = h;
        return feed.readObject();
    }

    Object shadowedYaml(String text) {
        Yaml parser = new Yaml();
        return parser.load(text); // FLAG
    }

    Object laterParserIsSafe(String text) {
        Yaml parser = new Yaml(new SafeConstructor());
        return parser.load(text);
    }

    // The session-cookie decoder shape: a try-with-resources stream, no filter.
    static Object decodeSession(byte[] data) throws Exception {
        try (ObjectInputStream in = new ObjectInputStream(new java.io.ByteArrayInputStream(data))) {
            return in.readObject(); // FLAG
        }
    }

    private static final ObjectInputFilter PERMISSIVE =
        ObjectInputFilter.Config.createFilter("*");
    private static ObjectInputFilter swappable =
        ObjectInputFilter.Config.createFilter("app.Session;!*");

    // A filter variable that allows everything, or a non-final one, proves nothing.
    static Object permissiveFilterVariable(byte[] data) throws Exception {
        try (ObjectInputStream in = new ObjectInputStream(new java.io.ByteArrayInputStream(data))) {
            in.setObjectInputFilter(PERMISSIVE);
            return in.readObject(); // FLAG
        }
    }

    static Object mutableFilterField(byte[] data) throws Exception {
        try (ObjectInputStream in = new ObjectInputStream(new java.io.ByteArrayInputStream(data))) {
            in.setObjectInputFilter(swappable);
            return in.readObject(); // FLAG
        }
    }

    private final ObjectInputFilter fieldAllow =
        ObjectInputFilter.Config.createFilter("com.acme.*;!*");

    // The restrictive field is shadowed by a caller-supplied parameter of the same name.
    Object parameterShadowsField(InputStream in, ObjectInputFilter fieldAllow) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in);
        ois.setObjectInputFilter(fieldAllow);
        return ois.readObject(); // FLAG
    }

    // A restrictive local in another method does not cover this one.
    void restrictiveLocalElsewhere() {
        ObjectInputFilter other = ObjectInputFilter.Config.createFilter("com.acme.*;!*");
    }

    Object localOfAnotherMethod(InputStream in, ObjectInputFilter other) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in);
        ois.setObjectInputFilter(other);
        return ois.readObject(); // FLAG
    }

    // An inherited field is not declared here: it may hold any filter.
    static class InheritedFilter extends Base {
        Object read(InputStream in) throws Exception {
            ObjectInputStream ois = new ObjectInputStream(in);
            ois.setObjectInputFilter(fieldAllow);
            return ois.readObject(); // FLAG
        }
    }

    static class Base {
        protected ObjectInputFilter fieldAllow = null;
    }

    Object lambdaParameter(InputStream in) {
        java.util.function.Function<ObjectInputFilter, Object> f = fieldAllow -> {
            try {
                ObjectInputStream ois = new ObjectInputStream(in);
                ois.setObjectInputFilter(fieldAllow);
                return ois.readObject(); // FLAG
            } catch (Exception e) {
                return null;
            }
        };
        return f.apply(null);
    }

    Object patternVariable(InputStream in, Object o) throws Exception {
        if (o instanceof ObjectInputFilter fieldAllow) {
            ObjectInputStream ois = new ObjectInputStream(in);
            ois.setObjectInputFilter(fieldAllow);
            return ois.readObject(); // FLAG
        }
        return null;
    }

    Object switchPatternVariable(InputStream in, Object o) throws Exception {
        switch (o) {
            case ObjectInputFilter fieldAllow -> {
                ObjectInputStream ois = new ObjectInputStream(in);
                ois.setObjectInputFilter(fieldAllow);
                return ois.readObject(); // FLAG
            }
            default -> {
                return null;
            }
        }
    }

    record Wrap(ObjectInputFilter f) {}

    Object recordPatternVariable(InputStream in, Object o) throws Exception {
        if (o instanceof Wrap(ObjectInputFilter fieldAllow)) {
            ObjectInputStream ois = new ObjectInputStream(in);
            ois.setObjectInputFilter(fieldAllow);
            return ois.readObject(); // FLAG
        }
        return null;
    }

    // A pattern variable shadows a field typed ObjectInputStream: its type is the pattern's.
    private ObjectInputStream shadowed;

    Object patternShadowsStreamField(Object o) throws Exception {
        if (o instanceof ObjectInputStream shadowed) {
            return shadowed.readObject(); // FLAG
        }
        return null;
    }

    private final ObjectInputFilter outerFilter =
        ObjectInputFilter.Config.createFilter("com.acme.*;!*");
    private final org.apache.commons.io.serialization.ValidatingObjectInputStream validatingObjectInputStream = null;

    interface Consts {
        ObjectInputFilter outerFilter = null;
    }

    static class BaseElsewhere {
        protected ObjectInputFilter outerFilter;
        protected ObjectInputStream validatingObjectInputStream;
    }

    // Inherited from a supertype that is not in this file: the outer final field is not it.
    Object anonymousSubclass(InputStream in) throws Exception {
        return new BaseElsewhere() {
            Object go() throws Exception {
                ObjectInputStream ois = new ObjectInputStream(in);
                ois.setObjectInputFilter(outerFilter);
                return ois.readObject(); // FLAG
            }
        }.go();
    }

    class ImplementsConstants implements Consts {
        Object go(InputStream in) throws Exception {
            ObjectInputStream ois = new ObjectInputStream(in);
            ois.setObjectInputFilter(outerFilter);
            return ois.readObject(); // FLAG
        }
    }

    enum WithBody {
        A {
            Object go(InputStream in) throws Exception {
                ObjectInputStream ois = new ObjectInputStream(in);
                ois.setObjectInputFilter(outerFilter);
                return ois.readObject(); // FLAG
            }
        };

        abstract Object go(InputStream in) throws Exception;
    }

    record RecordImplements(int x) implements Consts {
        Object go(InputStream in) throws Exception {
            ObjectInputStream ois = new ObjectInputStream(in);
            ois.setObjectInputFilter(outerFilter);
            return ois.readObject(); // FLAG
        }
    }

    Object localClassWithSuperclass(InputStream in) throws Exception {
        class Local extends BaseElsewhere {
            Object go() throws Exception {
                ObjectInputStream ois = new ObjectInputStream(in);
                ois.setObjectInputFilter(outerFilter);
                return ois.readObject(); // FLAG
            }
        }
        return new Local().go();
    }

    // The same shape for the receiver type: an inherited member hides the outer typed field.
    Object anonymousInheritedValidating(InputStream in) throws Exception {
        return new BaseElsewhere() {
            Object go() throws Exception {
                validatingObjectInputStream.accept(String.class);
                return validatingObjectInputStream.readObject(); // FLAG
            }
        }.go();
    }

    record RecordReader(ObjectInputFilter outerFilter) {
        Object recordComponentShadowsField(InputStream in) throws Exception {
            ObjectInputStream ois = new ObjectInputStream(in);
            ois.setObjectInputFilter(outerFilter);
            return ois.readObject(); // FLAG
        }
    }

    enum EnumOwn {
        A;

        private ObjectInputFilter outerFilter = null;

        Object enumFieldShadowsOuterFinal(InputStream in) throws Exception {
            ObjectInputStream ois = new ObjectInputStream(in);
            ois.setObjectInputFilter(outerFilter);
            return ois.readObject(); // FLAG
        }
    }

    enum EnumPermissive {
        A;

        private final ObjectInputFilter outerFilter = ObjectInputFilter.Config.createFilter("*");

        Object permissiveEnumField(InputStream in) throws Exception {
            ObjectInputStream ois = new ObjectInputStream(in);
            ois.setObjectInputFilter(outerFilter);
            return ois.readObject(); // FLAG
        }
    }

    interface ConstantHolder {
        ObjectInputFilter outerFilter = ObjectInputFilter.Config.createFilter("*");

        default Object interfaceConstantShadowsOuterFinal(InputStream in) throws Exception {
            ObjectInputStream ois = new ObjectInputStream(in);
            ois.setObjectInputFilter(outerFilter);
            return ois.readObject(); // FLAG
        }
    }

    // A body that does not declare the name stops the walk when it is an enum or interface.
    enum EnumWithoutField {
        A;

        Object go(InputStream in) throws Exception {
            ObjectInputStream ois = new ObjectInputStream(in);
            ois.setObjectInputFilter(outerFilter);
            return ois.readObject(); // FLAG
        }
    }

    interface InterfaceWithoutField {
        default Object go(InputStream in) throws Exception {
            ObjectInputStream ois = new ObjectInputStream(in);
            ois.setObjectInputFilter(outerFilter);
            return ois.readObject(); // FLAG
        }
    }

    // The same stop for the receiver type: a record component hides the outer typed field.
    record ValidatingComponent(ObjectInputStream validatingObjectInputStream) {
        Object go() throws Exception {
            validatingObjectInputStream.accept(String.class);
            return validatingObjectInputStream.readObject(); // FLAG
        }
    }

    @SuppressWarnings("final")
    private ObjectInputFilter annotatedNotFinal =
        ObjectInputFilter.Config.createFilter("com.acme.*;!*");

    void swapAnnotatedFilter(ObjectInputFilter other) {
        annotatedNotFinal = other;
    }

    // The word "final" in an annotation argument does not make the field final.
    Object annotationMentionsFinal(InputStream in) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in);
        ois.setObjectInputFilter(annotatedNotFinal);
        return ois.readObject(); // FLAG
    }

    // A pattern variable is in scope only where the test definitely matched.
    Object patternOnlyInsideBraces(Object o, InputStream in) throws Exception {
        if (o instanceof org.apache.commons.io.serialization.ValidatingObjectInputStream scoped) {
            scoped.accept(String.class);
        }
        ObjectInputStream scoped = new ObjectInputStream(in);
        return scoped.readObject(); // FLAG
    }

    private ObjectInputStream branchField;
    private ObjectInputStream caseField;
    private ObjectInputStream negField;

    Object patternInElseUsedInThen(Object o) throws Exception {
        if (o instanceof org.apache.commons.io.serialization.ValidatingObjectInputStream branchField) {
            branchField.accept(String.class);
            return null;
        } else {
            return branchField.readObject(); // FLAG
        }
    }

    Object patternInOneCaseUsedInAnother(Object o, int k) throws Exception {
        switch (k) {
            case 1:
                if (o instanceof org.apache.commons.io.serialization.ValidatingObjectInputStream caseField) {
                    caseField.accept(String.class);
                    return null;
                }
                break;
            default:
                return caseField.readObject(); // FLAG
        }
        return null;
    }

    Object patternInLambdaUsedAfter(Object o, InputStream in) throws Exception {
        java.util.function.Supplier<Object> s = () -> o instanceof Holder lam ? lam : null;
        ObjectInputStream lam = new ObjectInputStream(in);
        return lam.readObject(); // FLAG
    }

    Object negatedPatternWithoutReturn(Object o) throws Exception {
        if (!(o instanceof org.apache.commons.io.serialization.ValidatingObjectInputStream negField)) {
            System.out.println("not validating");
        }
        return negField.readObject(); // FLAG
    }

    private final org.apache.commons.io.serialization.ValidatingObjectInputStream strictObjectInputStream =
        null;

    // A same-named pattern variable from a construct the scope proofs do not cover must not
    // leave the outer ValidatingObjectInputStream field to vouch for the read.
    Object negatedWhileShadowsValidating(Object o, InputStream in) throws Exception {
        while (!(o instanceof Holder strictObjectInputStream)) {
            o = null;
        }
        strictObjectInputStream.accept(String.class);
        ObjectInputStream ois = new ObjectInputStream(in);
        ois.setObjectInputFilter(null);
        return strictObjectInputStream.readObject(); // FLAG
    }

    Object doWhileShadowsValidating(Object o) throws Exception {
        do {
            o = null;
        } while (!(o instanceof Holder strictObjectInputStream));
        strictObjectInputStream.accept(String.class);
        return strictObjectInputStream.readObject(); // FLAG
    }

    Object lambdaBindingUsedPastIt(Object o) throws Exception {
        java.util.function.Supplier<Object> s = () -> o instanceof Holder strictObjectInputStream ? strictObjectInputStream : null;
        strictObjectInputStream.accept(String.class);
        return strictObjectInputStream.readObject(); // FLAG
    }

    Object ifInsideSwitchGroup(Object o, int k) throws Exception {
        switch (k) {
            case 1:
                if (!(o instanceof Holder strictObjectInputStream)) {
                    break;
                }
                strictObjectInputStream.accept(String.class);
                return strictObjectInputStream.readObject(); // FLAG
            default:
                return null;
        }
        return null;
    }

    // A plain LOCAL class inside the pattern variable's flow scope must not continue the lookup
    // outward to the outer ValidatingObjectInputStream field of the same name.
    Object localClassInPatternScope(Object o) throws Exception {
        if (o instanceof Holder strictObjectInputStream) {
            class Local {
                Object go() throws Exception {
                    strictObjectInputStream.accept(String.class);
                    return strictObjectInputStream.readObject(); // FLAG
                }
            }
            return new Local().go();
        }
        return null;
    }

    static class Holder {
        Object readObject() {
            return null;
        }
    }
}
