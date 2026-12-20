import java.io.InputStream;
import java.io.ObjectInputFilter;
import java.io.ObjectInputStream;
import java.io.ObjectStreamClass;
import org.apache.commons.io.serialization.ValidatingObjectInputStream;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;

// Nothing in this file may be reported by java/no-unsafe-deserialization.
class SafeStreams {
    static class AllowlistStream extends ObjectInputStream {
        AllowlistStream(InputStream in) throws java.io.IOException {
            super(in);
        }

        @Override
        protected Class<?> resolveClass(ObjectStreamClass desc)
                throws java.io.IOException, ClassNotFoundException {
            if (!desc.getName().startsWith("com.example.model.")) {
                throw new java.io.InvalidClassException("Unauthorized class", desc.getName());
            }
            return super.resolveClass(desc);
        }
    }

    static class ReturnOrThrowStream extends ObjectInputStream {
        ReturnOrThrowStream(InputStream in) throws java.io.IOException {
            super(in);
        }

        @Override
        protected Class<?> resolveClass(ObjectStreamClass desc)
                throws java.io.IOException, ClassNotFoundException {
            if (desc.getName().startsWith("com.example.model.")) {
                return super.resolveClass(desc);
            }
            throw new java.io.InvalidClassException("Unauthorized class", desc.getName());
        }
    }

    Object returnOrThrow(InputStream in) throws Exception {
        return new ReturnOrThrowStream(in).readObject();
    }

    Object allowlistSubclass(InputStream in) throws Exception {
        return new AllowlistStream(in).readObject();
    }

    Object allowlistSubclassInLocal(InputStream in) throws Exception {
        ObjectInputStream ois = new AllowlistStream(in);
        return ois.readObject();
    }

    Object anonymousSubclass(InputStream in) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in) {
            @Override
            protected Class<?> resolveClass(ObjectStreamClass desc)
                    throws java.io.IOException, ClassNotFoundException {
                if (!desc.getName().equals("java.lang.String")) {
                    throw new java.io.InvalidClassException("Unauthorized class", desc.getName());
                }
                return super.resolveClass(desc);
            }
        };
        return ois.readObject();
    }

    Object filterSet(InputStream in) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in);
        ois.setObjectInputFilter(ObjectInputFilter.Config.createFilter("com.example.model.*;!*"));
        return ois.readObject();
    }

    Object filterWithLimitsAndRejects(InputStream in) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in);
        ois.setObjectInputFilter(ObjectInputFilter.Config.createFilter(
                "maxdepth=5;com.example.model.*;!com.example.model.Internal;!*"));
        return ois.readObject();
    }

    Object filterOnParameter(ObjectInputStream ois) throws Exception {
        ois.setObjectInputFilter(ObjectInputFilter.Config.createFilter("com.example.model.*;!*"));
        return ois.readObject();
    }

    Object validating(InputStream in) throws Exception {
        ValidatingObjectInputStream ois = new ValidatingObjectInputStream(in);
        ois.accept(String.class);
        return ois.readObject();
    }

    Object validatingChained(InputStream in) throws Exception {
        return new ValidatingObjectInputStream(in).accept(String.class).readObject();
    }

    Object yamlSafe(String text) {
        Yaml yaml = new Yaml(new SafeConstructor());
        return yaml.load(text);
    }

    Object yamlSafeInline(String text) {
        return new Yaml(new SafeConstructor()).load(text);
    }

    // The name `feed` is a plain holder here; an ObjectInputStream of the same name in another
    // method must not make this read look like deserialization.
    Object holderBeforeAStreamOfTheSameName(Holder feed) {
        return feed.readObject();
    }

    Object streamWithTheSameName(InputStream in) throws Exception {
        ObjectInputStream feed = new ObjectInputStream(in);
        feed.setObjectInputFilter(ObjectInputFilter.Config.createFilter("com.example.model.*;!*"));
        return feed.readUnshared();
    }

    Object parserBeforeAYamlOfTheSameName(Holder parser, String text) {
        return parser.load(text);
    }

    Object yamlWithTheSameName(String text) {
        Yaml parser = new Yaml(new SafeConstructor());
        return parser.load(text);
    }

    private static final ObjectInputFilter ONLY_SESSION =
        ObjectInputFilter.Config.createFilter("app.Session;java.lang.String;!*");

    // An allowlist kept in a final field, as the session-cookie fix does.
    static Object decodeSession(byte[] data) throws Exception {
        try (ObjectInputStream in = new ObjectInputStream(new java.io.ByteArrayInputStream(data))) {
            in.setObjectInputFilter(ONLY_SESSION);
            return in.readObject();
        }
    }

    static Object localFilterVariable(byte[] data) throws Exception {
        ObjectInputFilter only = ObjectInputFilter.Config.createFilter("app.Session;!*");
        try (ObjectInputStream in = new ObjectInputStream(new java.io.ByteArrayInputStream(data))) {
            in.setObjectInputFilter(only);
            return in.readObject();
        }
    }

    // A pattern variable of a harmless type shadows a stream-typed field: not a stream.
    private ObjectInputStream shadowedStream;

    Object patternShadowsStreamField(Object o) throws Exception {
        if (o instanceof Holder shadowedStream) {
            return shadowedStream.readObject();
        }
        return null;
    }

    private final ObjectInputFilter plainOuter =
        ObjectInputFilter.Config.createFilter("com.acme.*;!*");

    // A plain nested class has no supertype: the outer final field applies.
    static class PlainNested {
        Object go(InputStream in) throws Exception {
            ObjectInputStream ois = new ObjectInputStream(in);
            ois.setObjectInputFilter(OUTER_PLAIN);
            return ois.readObject();
        }
    }

    private static final ObjectInputFilter OUTER_PLAIN =
        ObjectInputFilter.Config.createFilter("com.acme.*;!*");

    // An enum's own legitimate final allowlist is still honoured.
    enum EnumOwnFinal {
        A;

        private static final ObjectInputFilter ENUM_ALLOW =
            ObjectInputFilter.Config.createFilter("com.acme.*;!*");

        Object go(InputStream in) throws Exception {
            ObjectInputStream ois = new ObjectInputStream(in);
            ois.setObjectInputFilter(ENUM_ALLOW);
            return ois.readObject();
        }
    }

    interface InterfaceOwnConstant {
        ObjectInputFilter IFACE_ALLOW = ObjectInputFilter.Config.createFilter("com.acme.*;!*");

        default Object go(InputStream in) throws Exception {
            ObjectInputStream ois = new ObjectInputStream(in);
            ois.setObjectInputFilter(IFACE_ALLOW);
            return ois.readObject();
        }
    }

    @SuppressWarnings("unused")
    private final ObjectInputFilter annotatedFinal =
        ObjectInputFilter.Config.createFilter("com.acme.*;!*");

    Object annotatedFinalField(InputStream in) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in);
        ois.setObjectInputFilter(annotatedFinal);
        return ois.readObject();
    }

    // A pattern variable used inside its true branch, on a real validating stream.
    Object patternInTrueBranch(Object o) throws Exception {
        if (o instanceof org.apache.commons.io.serialization.ValidatingObjectInputStream checked) {
            checked.accept(String.class);
            return checked.readObject();
        }
        return null;
    }

    // A negated test whose body returns keeps the binding in scope after the if.
    Object negatedPatternThenUse(Object o) throws Exception {
        if (!(o instanceof org.apache.commons.io.serialization.ValidatingObjectInputStream guarded)) {
            return null;
        }
        guarded.accept(String.class);
        return guarded.readObject();
    }

    Object patternInAndChain(Object o) throws Exception {
        if (o instanceof org.apache.commons.io.serialization.ValidatingObjectInputStream chain
                && chain.hashCode() != 0) {
            chain.accept(String.class);
            return chain.readObject();
        }
        return null;
    }

    private final org.apache.commons.io.serialization.ValidatingObjectInputStream trustedObjectInputStream =
        null;

    // No same-named binding in the method: the field's trusted type stands.
    Object fieldWithoutBinding() throws Exception {
        trustedObjectInputStream.accept(String.class);
        return trustedObjectInputStream.readObject();
    }

    // A proved in-scope binding of a real validating stream resolves to its own type.
    Object provenBindingShadowsField(Object o) throws Exception {
        if (o instanceof org.apache.commons.io.serialization.ValidatingObjectInputStream provenChecked) {
            provenChecked.accept(String.class);
            return provenChecked.readObject();
        }
        return null;
    }

    static class Holder {
        Object readObject() {
            return null;
        }

        Object load(String text) {
            return null;
        }
    }
}
