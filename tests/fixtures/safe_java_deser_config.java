import com.esotericsoftware.kryo.Kryo;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.jsontype.BasicPolymorphicTypeValidator;
import com.fasterxml.jackson.databind.jsontype.PolymorphicTypeValidator;
import com.thoughtworks.xstream.XStream;

// Nothing in this file may be reported by java/insecure-deserializer-config.
class SafeDeserConfig {
    private final XStream field = new XStream();

    SafeDeserConfig() {
        XStream.setupDefaultSecurity(field);
        field.allowTypes(new Class[] {String.class});
    }

    Object fieldUse(String xml) {
        return field.fromXML(xml);
    }

    Object allowTypes(String xml) {
        XStream x = new XStream();
        x.allowTypes(new Class[] {String.class});
        return x.fromXML(xml);
    }

    Object allowTypeHierarchy(String xml) {
        XStream x = new XStream();
        x.allowTypeHierarchy(Number.class);
        return x.fromXML(xml);
    }

    Object permission(String xml) {
        XStream x = new XStream();
        x.addPermission(com.thoughtworks.xstream.security.NoTypePermission.NONE);
        x.allowTypesByWildcard(new String[] {"com.example.model.**"});
        return x.fromXML(xml);
    }

    Object defaultSecurity(String xml) {
        XStream x = new XStream();
        XStream.setupDefaultSecurity(x);
        return x.fromXML(xml);
    }

    Object helperInSameFile(String xml) {
        XStream x = new XStream();
        restrict(x);
        return x.fromXML(xml);
    }

    private static void restrict(XStream x) {
        x.allowTypes(new Class[] {String.class});
    }

    XStream createdNeverRead() {
        XStream x = new XStream();
        x.alias("item", String.class);
        return restrictAndReturn(x);
    }

    private static XStream restrictAndReturn(XStream x) {
        x.allowTypes(new Class[] {String.class});
        return x;
    }

    ObjectMapper typedValidator() {
        PolymorphicTypeValidator ptv = BasicPolymorphicTypeValidator.builder()
                .allowIfSubType("com.example.model.")
                .allowIfBaseType(Number.class)
                .build();
        ObjectMapper m = new ObjectMapper();
        m.activateDefaultTyping(ptv, ObjectMapper.DefaultTyping.NON_FINAL);
        return m;
    }

    ObjectMapper plainMapper() {
        return new ObjectMapper();
    }

    void kryoRegistered(Kryo kryo) {
        kryo.setRegistrationRequired(true);
        kryo.register(String.class);
    }

    void autoTypeOff(com.alibaba.fastjson.parser.ParserConfig config) {
        config.setAutoTypeSupport(false);
    }
}
