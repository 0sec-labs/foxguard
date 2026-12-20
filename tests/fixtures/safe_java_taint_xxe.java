import javax.servlet.http.HttpServletRequest;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.SAXParserFactory;
import javax.xml.stream.XMLInputFactory;
import javax.xml.transform.Transformer;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.stream.StreamSource;
import javax.xml.validation.SchemaFactory;
import org.xml.sax.InputSource;
import org.xml.sax.XMLReader;
import org.xml.sax.helpers.XMLReaderFactory;

class XxeSafe {
    void doctypeDisallowed(HttpServletRequest request) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        DocumentBuilder db = dbf.newDocumentBuilder();
        db.parse(request.getInputStream());
    }

    void secureProcessing(HttpServletRequest request) throws Exception {
        TransformerFactory tf = TransformerFactory.newInstance();
        tf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        Transformer t = tf.newTransformer();
        t.transform(new StreamSource(request.getInputStream()), null);
    }

    void externalAccessDisabled(HttpServletRequest request) throws Exception {
        SchemaFactory sf = SchemaFactory.newInstance(XMLConstants.W3C_XML_SCHEMA_NS_URI);
        sf.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        sf.setProperty(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
        sf.newSchema(new StreamSource(request.getInputStream()));
    }

    void bothEntityFeatures(HttpServletRequest request) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setFeature("http://xml.org/sax/features/external-general-entities", false);
        dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
        dbf.newDocumentBuilder().parse(request.getInputStream());
    }

    void staxDtdOff(HttpServletRequest request) throws Exception {
        XMLInputFactory xif = XMLInputFactory.newInstance();
        xif.setProperty(XMLInputFactory.SUPPORT_DTD, false);
        xif.createXMLStreamReader(request.getInputStream());
    }

    // Hardened on the XMLReader itself.
    void readerHardened(HttpServletRequest request) throws Exception {
        XMLReader reader = XMLReaderFactory.createXMLReader();
        reader.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        reader.parse(new InputSource(request.getReader()));
    }

    // Hardening in a try whose handler rethrows: the parse is only reached
    // when the feature was set.
    void hardenedInTryThatRethrows(HttpServletRequest request) throws Exception {
        SAXParserFactory spf = SAXParserFactory.newInstance();
        try {
            spf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
        spf.newSAXParser().parse(request.getInputStream(), new org.xml.sax.helpers.DefaultHandler());
    }

    // The XML does not come from the request.
    void trustedInput() throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.newDocumentBuilder().parse("classpath-config.xml");
    }

    // The factory comes from elsewhere (parameter): its hardening cannot be
    // judged here, so this rule stays quiet (java/no-xxe covers the creation).
    void factoryFromCaller(HttpServletRequest request, DocumentBuilderFactory dbf) throws Exception {
        dbf.newDocumentBuilder().parse(request.getInputStream());
    }
}
