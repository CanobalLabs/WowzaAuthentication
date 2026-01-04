package com.canobal.wowza.publishauthentication;

import com.wowza.wms.application.*;
import com.wowza.wms.module.*;
import com.wowza.wms.client.*;
import com.wowza.wms.request.*;
import com.wowza.wms.amf.*;
import java.net.HttpURLConnection;
import java.net.URL;
import java.io.InputStreamReader;
import java.io.BufferedReader;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import org.json.JSONObject; 

public class PublishAuthentication extends ModuleBase {

    private static final String AUTH_API_URL = "https://play.question.house/ap/devops/stream/authenticate"; 
    private static final String TARGET_STREAM_NAME = "_source";
    private static final String AUTH_TOKEN = ""; // Replace this with the COMMUNICATION_SECRET

    public void onAppStart(IApplicationInstance appInstance) {
        getLogger().info("PublishAuthentication: Module Started (AMF Intercept Mode)");
    }

    public void publish(IClient client, RequestFunction function, AMFDataList params) {
        getLogger().info("PublishAuthentication: Intercepted PUBLISH command");

        String streamKey = getParamString(params, PARAM1);
        getLogger().info("PublishAuthentication: Processing Stream Key: " + streamKey);

        if (streamKey != null) {
            // 1. Call your API
            String authorizedUsername = callExternalAuth(streamKey);

            // If Auth Fails (API returns 401/403 or network error)
            if (authorizedUsername == null) {
                getLogger().warn("PublishAuthentication: Auth Failed. Sending error to OBS.");
                
                // 2. SEND ERROR TO OBS
                // "NetStream.Publish.BadName" triggers the "Stream Key invalid" logic in OBS
                sendClientError(client, "NetStream.Publish.BadName", "Authentication Failed: Invalid Stream Key");
                
                // 3. Close the connection gracefully
                client.setShutdownClient(true);
                return; // Stop processing so we don't start the stream
            }

            // Auth Success
            getLogger().info("PublishAuthentication: Auth Success for " + authorizedUsername + ". Rewriting to " + TARGET_STREAM_NAME);
            
            client.getProperties().setProperty("rtmpAuthUser", authorizedUsername);

            // Rewrite the AMF Packet
            params.set(PARAM1, new AMFDataItem(TARGET_STREAM_NAME));
        }

        // Pass to Wowza Core
        invokePrevious(client, function, params);
    }
    
    public void releaseStream(IClient client, RequestFunction function, AMFDataList params) {
         String streamKey = getParamString(params, PARAM1);
         if (streamKey != null) {
             params.set(PARAM1, new AMFDataItem(TARGET_STREAM_NAME));
         }
         invokePrevious(client, function, params);
    }

    // --- NEW HELPER METHOD FOR OBS ERRORS ---
    private void sendClientError(IClient client, String code, String description) {
        AMFDataObj amfObj = new AMFDataObj();
        amfObj.put("level", new AMFDataItem("error"));
        amfObj.put("code", new AMFDataItem(code));
        amfObj.put("description", new AMFDataItem(description));
        amfObj.put("clientid", new AMFDataItem(client.getClientId()));
        
        // This specific command "onStatus" tells OBS to read the error object
        client.call("onStatus", null, amfObj);
    }

    // =========================================================
    // AUTH HELPER
    // =========================================================

    private String callExternalAuth(String streamKey) {
        try {
            URL url = new URL(AUTH_API_URL);
            HttpURLConnection conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod("POST");
            conn.setRequestProperty("Content-Type", "application/json");
            conn.setRequestProperty("Authorization", AUTH_TOKEN);
            conn.setDoOutput(true);
            conn.setConnectTimeout(5000); 

            JSONObject json = new JSONObject();
            json.put("streamKey", streamKey);

            try (OutputStream os = conn.getOutputStream()) {
                byte[] input = json.toString().getBytes(StandardCharsets.UTF_8);
                os.write(input, 0, input.length);
            }

            int code = conn.getResponseCode();
            
            // Explicitly handle 401/403 as failure
            if (code == 401 || code == 403) {
                getLogger().warn("PublishAuthentication: API rejected key (Status " + code + ")");
                return null;
            }
            if (code != 200) {
                 getLogger().error("PublishAuthentication: API Error (Status " + code + ")");
                 return null;
            }

            try (BufferedReader br = new BufferedReader(new InputStreamReader(conn.getInputStream(), StandardCharsets.UTF_8))) {
                StringBuilder response = new StringBuilder();
                String line;
                while ((line = br.readLine()) != null) response.append(line);
                
                try {
                    JSONObject respJson = new JSONObject(response.toString());
                    if (respJson.has("username")) return respJson.getString("username");
                } catch (Exception e) {}
            }
            return streamKey; 

        } catch (Exception e) {
            getLogger().error("PublishAuthentication: Connection Error", e);
            return null;
        }
    }
}