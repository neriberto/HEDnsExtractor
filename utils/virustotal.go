package utils

import (
	"fmt"
	"net/http"
	"net/http/httputil"
	"strconv"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/tidwall/gjson"
)

type Virustotal struct {
}

const vt_url = "https://www.virustotal.com"

func (c *Virustotal) GetVtReport(domain string) (uint64, error) {
	urlBase := fmt.Sprintf("%s/api/v3/domains/%s", vt_url, domain)

	str, err := c.request(urlBase)
	if err != nil {
		return 0, fmt.Errorf("getting VirusTotal report for %s: %w", domain, err)
	}

	return parseVtReport(domain, str)
}

func parseVtReport(domain, response string) (uint64, error) {
	malicious := gjson.Get(response, "data.attributes.last_analysis_stats.malicious")
	suspicious := gjson.Get(response, "data.attributes.last_analysis_stats.suspicious")
	if !malicious.Exists() || !suspicious.Exists() || malicious.Type != gjson.Number || suspicious.Type != gjson.Number {
		return 0, fmt.Errorf("VirusTotal returned an invalid report for %s", domain)
	}
	maliciousCount, err := strconv.ParseUint(malicious.Raw, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("VirusTotal returned an invalid report for %s", domain)
	}
	suspiciousCount, err := strconv.ParseUint(suspicious.Raw, 10, 64)
	if err != nil || maliciousCount > ^uint64(0)-suspiciousCount {
		return 0, fmt.Errorf("VirusTotal returned an invalid report for %s", domain)
	}
	vtScore := maliciousCount + suspiciousCount
	return vtScore, nil
}

func (c *Virustotal) request(urlBase string) (string, error) {
	request, err := retryablehttp.NewRequest("GET", urlBase, nil)
	if err != nil {
		gologger.Error().Msgf("Error creating request: %v", err)
		return "", err
	}
	request.Header.Set("x-apikey", OptionCmd.VtApiKey)

	opts := retryablehttp.DefaultOptionsSpraying
	client := retryablehttp.NewClient(opts)
	response, err := client.Do(request)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		return "", fmt.Errorf("VirusTotal returned HTTP %d", response.StatusCode)
	}

	bin, err := httputil.DumpResponse(response, true)
	if err != nil {
		gologger.Error().Msgf("Error dumping response: %v", err)
		return "", err
	}
	str := string(bin)
	return str, nil
}
