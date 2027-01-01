import com.esotericsoftware.kryo.Kryo;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.jsontype.BasicPolymorphicTypeValidator;
import com.fasterxml.jackson.databind.jsontype.PolymorphicTypeValidator;
import com.fasterxml.jackson.databind.jsontype.impl.LaissezFaireSubTypeValidator;
import com.thoughtworks.xstream.XStream;

// Every line marked FLAG must be reported by java/insecure-deserializer-config
// and nothing else may be. "FLAG low" lines have confidence below 0.5.
class DeserConfig {
    Object xstreamPlain(String xml) {
        XStream x = new XStream(); // FLAG
        return x.fromXML(xml);
    }

    Object xstreamInline(String xml) {
        return new XStream().fromXML(xml); // FLAG
    }

    Object xstreamDenyOnly(String xml) {
        XStream x = new XStream(); // FLAG low
        x.denyTypes(new String[] {"java.lang.ProcessBuilder"});
        return x.fromXML(xml);
    }

    Object xstreamOtherInstanceAllowed(String xml) {
        XStream configured = new XStream();
        configured.allowTypes(new Class[] {String.class});
        XStream bare = new XStream(); // FLAG
        return bare.fromXML(xml);
    }

    Object xstreamAllowlistOnlyWhenAsked(String xml, boolean strict) {
        XStream x = new XStream(); // FLAG low
        if (strict) {
            x.allowTypes(new Class[] {String.class});
        }
        return x.fromXML(xml);
    }

    Object xstreamHandedToUnknownCode(String xml) {
        XStream x = new XStream(); // FLAG low
        Registry.register(x);
        return x.fromXML(xml);
    }

    XStream xstreamGetter() {
        return new XStream(); // FLAG low
    }

    ObjectMapper defaultTyping() {
        ObjectMapper m = new ObjectMapper();
        m.enableDefaultTyping(); // FLAG
        return m;
    }

    ObjectMapper defaultTypingNonFinal() {
        ObjectMapper m = new ObjectMapper();
        m.enableDefaultTyping(ObjectMapper.DefaultTyping.NON_FINAL); // FLAG
        return m;
    }

    ObjectMapper laissezFaire() {
        ObjectMapper m = new ObjectMapper();
        m.activateDefaultTyping(LaissezFaireSubTypeValidator.instance); // FLAG
        return m;
    }

    ObjectMapper objectBaseType() {
        PolymorphicTypeValidator ptv = BasicPolymorphicTypeValidator.builder()
                .allowIfBaseType(Object.class)
                .build();
        ObjectMapper m = new ObjectMapper();
        m.activateDefaultTyping(ptv, ObjectMapper.DefaultTyping.NON_FINAL); // FLAG
        return m;
    }

    ObjectMapper objectSubTypeInline() {
        ObjectMapper m = new ObjectMapper();
        m.activateDefaultTyping( // FLAG
                BasicPolymorphicTypeValidator.builder().allowIfSubType(Object.class).build());
        return m;
    }

    void kryoUnregistered(Kryo kryo) {
        kryo.setRegistrationRequired(false); // FLAG
    }

    void autoType(com.alibaba.fastjson.parser.ParserConfig config) {
        config.setAutoTypeSupport(true); // FLAG
    }
}
