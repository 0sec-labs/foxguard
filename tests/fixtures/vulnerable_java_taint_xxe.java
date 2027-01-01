import javax.servlet.http.HttpServletRequest;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.SAXParser;
import javax.xml.parsers.SAXParserFactory;
import javax.xml.stream.XMLInputFactory;
import javax.xml.transform.Transformer;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.stream.StreamSource;
import javax.xml.validation.SchemaFactory;
import org.xml.sax.InputSource;
import org.xml.sax.XMLReader;
import org.xml.sax.helpers.XMLReaderFactory;
import java.io.StringReader;

class XxeVulnerable {
    // Plain factory, never hardened.
    void domParse(HttpServletRequest request) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        DocumentBuilder db = dbf.newDocumentBuilder();
        String xml = request.getParameter("xml");
        db.parse(new InputSource(new StringReader(xml)));
    }

    // Inline chain: nothing can have hardened it.
    void inlineChain(HttpServletRequest request) throws Exception {
        DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(request.getInputStream());
    }

    void saxParse(HttpServletRequest request) throws Exception {
        SAXParserFactory spf = SAXParserFactory.newInstance();
        SAXParser parser = spf.newSAXParser();
        parser.parse(request.getInputStream(), new org.xml.sax.helpers.DefaultHandler());
    }

    void xmlReader(HttpServletRequest request) throws Exception {
        XMLReader reader = XMLReaderFactory.createXMLReader();
        reader.parse(new InputSource(request.getReader()));
    }

    void stax(HttpServletRequest request) throws Exception {
        XMLInputFactory xif = XMLInputFactory.newInstance();
        xif.createXMLStreamReader(request.getInputStream());
    }

    void transformer(HttpServletRequest request) throws Exception {
        TransformerFactory tf = TransformerFactory.newInstance();
        Transformer t = tf.newTransformer();
        t.transform(new StreamSource(request.getInputStream()), null);
    }

    void stylesheet(HttpServletRequest request) throws Exception {
        TransformerFactory tf = TransformerFactory.newInstance();
        tf.newTransformer(new StreamSource(new StringReader(request.getParameter("xsl"))));
    }

    void schema(HttpServletRequest request) throws Exception {
        SchemaFactory sf = SchemaFactory.newInstance(XMLConstants.W3C_XML_SCHEMA_NS_URI);
        sf.newSchema(new StreamSource(request.getInputStream()));
    }

    // UNSAFE TWIN: a DIFFERENT factory is hardened; this one is not. The
    // file-level java/no-xxe rule is silenced by the other factory's
    // setFeature, this rule is not.
    void otherFactoryHardened(HttpServletRequest request) throws Exception {
        DocumentBuilderFactory safe = DocumentBuilderFactory.newInstance();
        safe.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.newDocumentBuilder().parse(request.getInputStream());
    }

    // UNSAFE TWIN: hardening on one branch only.
    void hardenedInBranch(HttpServletRequest request, boolean strict) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        if (strict) {
            dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        }
        dbf.newDocumentBuilder().parse(request.getInputStream());
    }

    // UNSAFE TWIN: hardening after the parse.
    void hardenedTooLate(HttpServletRequest request) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        DocumentBuilder db = dbf.newDocumentBuilder();
        db.parse(request.getInputStream());
        dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
    }

    // UNSAFE TWIN: the feature is set to the wrong value.
    void wrongValue(HttpServletRequest request) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", false);
        dbf.newDocumentBuilder().parse(request.getInputStream());
    }

    // UNSAFE TWIN: only one of the two entity features is turned off.
    void halfEntities(HttpServletRequest request) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setFeature("http://xml.org/sax/features/external-general-entities", false);
        dbf.newDocumentBuilder().parse(request.getInputStream());
    }

    // UNSAFE TWIN: an unrelated feature does not harden anything.
    void unrelatedFeature(HttpServletRequest request) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setNamespaceAware(true);
        dbf.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", true);
        dbf.newDocumentBuilder().parse(request.getInputStream());
    }

    // UNSAFE TWIN: hardening inside a try whose handler swallows the error,
    // so the parse can run unhardened.
    void swallowedFailure(HttpServletRequest request) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        try {
            dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        } catch (Exception e) {
            System.err.println("could not harden");
        }
        dbf.newDocumentBuilder().parse(request.getInputStream());
    }
}
