import requests
import os

# API Endpoint
url = "http://127.0.0.1:8001/analyze"

# Paths to sample reports
sonar_file = "/home/riya.choudhary@apmosys.mahape/Documents/DevSecOps/UPLOADS/2026-02-25-apm-service-issues-report.xlsx"
sbom_file = "/home/riya.choudhary@apmosys.mahape/Documents/DevSecOps/UPLOADS/Vulnerability_Report_Netraa-APM_netra_apm_2026-02-25.xlsx"
zap_file = "/home/riya.choudhary@apmosys.mahape/Documents/DevSecOps/UPLOADS/netraa_report_zap.html"

# Prepare files for multipart/form-data
files = {
    "sonar_file": ("sonar_report.xlsx", open(sonar_file, "rb"), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
    "sbom_file": ("sbom_report.xlsx", open(sbom_file, "rb"), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
    "zap_file": ("zap_report.html", open(zap_file, "rb"), "text/html"),
}

print("Sending request to API...")
try:
    response = requests.post(url, files=files, timeout=300)
    
    if response.status_code == 200:
        print("\n--- Response Received ---")
        data = response.json()
        print(f"Decision: {data['decision']}")
        print(f"Combined Risk: {data['combined_risk']}")
        print("\nAI Advisory:")
        print(data['ai_advisory'])
        
        # Save output to a file for convenience
        with open("api_output.json", "w") as f:
            import json
            json.dump(data, f, indent=4)
        print("\nFull output saved to api_output.json")
    else:
        print(f"Error: {response.status_code}")
        print(response.text)
except Exception as e:
    print(f"An error occurred: {e}")
finally:
    # Close files
    for key in files:
        files[key][1].close()
