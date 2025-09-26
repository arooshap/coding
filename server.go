//Solution to check for CRLs
package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/dmwm/auth-proxy-server/auth"
	"github.com/dmwm/auth-proxy-server/cric"
	"github.com/dmwm/auth-proxy-server/logging"
	"github.com/dmwm/cmsauth"
	rotatelogs "github.com/lestrrat-go/file-rotatelogs"
	"github.com/shirou/gopsutil/cpu"
)

// StartTime of the server
var StartTime time.Time

// NumPhysicalCores represents number of cores in our node
var NumPhysicalCores int

// NumLogicalCores represents number of cores in our node
var NumLogicalCores int

// CMSAuth structure to create CMS Auth headers
var CMSAuth cmsauth.CMSAuth

// revoked cert serials (refreshed periodically)
var revoked atomic.Value

// redirectToHTTPS will redirect all HTTP requests to HTTPS
func redirectToHTTPS(w http.ResponseWriter, r *http.Request) {
	httpsURL := fmt.Sprintf("https://%s%s", r.Host, r.URL.RequestURI())
	log.Printf("redirect %s to https\n", r.URL.String())
	http.Redirect(w, r, httpsURL, http.StatusMovedPermanently)
}

// loadLocalCRLs parses CRLs from fetch-crl under /etc/grid-security/certificates
func loadLocalCRLs(certsDir string) map[string]bool {
	revoked := make(map[string]bool)
	files, _ := filepath.Glob(filepath.Join(certsDir, "*.[rR][0-9]"))
	more, _ := filepath.Glob(filepath.Join(certsDir, "*.crl"))
	files = append(files, more...)

	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		if block, _ := pem.Decode(data); block != nil && strings.Contains(block.Type, "CRL") {
			data = block.Bytes
		}
		crl, err := x509.ParseCRL(data)
		if err != nil {
			continue
		}
		for _, rc := range crl.TBSCertList.RevokedCertificates {
			revoked[rc.SerialNumber.String()] = true
		}
	}
	return revoked
}

// startCRLRefresher updates revoked certs periodically
func startCRLRefresher(certsDir string, interval time.Duration) {
	go func() {
		for {
			crls := loadLocalCRLs(certsDir)
			revoked.Store(crls)
			log.Printf("CRLs refreshed, %d revoked certs loaded", len(crls))
			time.Sleep(interval)
		}
	}()
}

// Server starts APS server
func Server(config string, port, metricsPort int, logFile string, useX509, useX509middleware, scitokens, rules bool) {
	err := parseConfig(config)
	if err != nil {
		log.Fatalf("unable to parse config %s, error %v\n", config, err)
	}
	if rules {
		printRules()
		return
	}

	// configure logger with log time, filename, and line number
	log.SetFlags(0)
	if Config.Verbose > 0 {
		log.SetFlags(log.Lshortfile)
	}
	log.SetOutput(new(logging.LogWriter))
	if logFile != "" {
		log.Println("overwrite server log file to", logFile)
		if logFile == "stdout" {
			Config.LogFile = ""
		} else {
			Config.LogFile = logFile
		}
	}
	if Config.LogFile != "" {
		rl, err := rotatelogs.New(LogName())
		if err == nil {
			rotlogs := logging.RotateLogWriter{RotateLogs: rl}
			log.SetOutput(rotlogs)
		}
	}
	// initialize logging module
	logging.CMSMonitType = Config.MonitType
	logging.CMSMonitProducer = Config.MonitProducer
	if Config.ZapLogger != "" {
		log.Printf("Use zap logger with %s format", Config.ZapLogger)
		logging.ZapLogger = Config.ZapLogger
	}

	if port > 0 {
		log.Println("overwrite server port number to", port)
		Config.Port = port
	}
	if metricsPort > 0 {
		log.Println("overwrite server metrics port number to", metricsPort)
		Config.MetricsPort = metricsPort
	}
	if Config.Verbose > 0 {
		log.Printf("%+v\n", Config.String())
	}

	// read RootCAs once
	_rootCAs = RootCAs()

	// load CRLs once and start refresher
	revoked.Store(loadLocalCRLs("/etc/grid-security/certificates/*crl_url"))
	startCRLRefresher("/etc/grid-security/certificates", 6*time.Hour)

	// initialize ingress rules only once
	_ingressMap, _ingressRules = readIngressRules()

	// setup StartTime and metrics last update time
	StartTime = time.Now()
	MetricsLastUpdateTime = time.Now()
	NumPhysicalCores, err = cpu.Counts(false)
	if err != nil {
		log.Printf("unable to get number of physical cores, error %v\n", err)
		NumPhysicalCores = 0
	}
	NumLogicalCores, err = cpu.Counts(true)
	if err != nil {
		log.Printf("unable to get number of logical cores, error %v\n", err)
		NumLogicalCores = 0
	}

	// initialize all particiapted providers
	auth.Init(Config.Providers, Config.Verbose)

	// initialize cmsauth module
	CMSAuth.Init(Config.Hmac)

	// initialize log collector attributes
	logging.CollectorURL = Config.CollectorURL
	logging.CollectorLogin = Config.CollectorLogin
	logging.CollectorPassword = Config.CollectorPassword
	logging.CollectorSize = Config.CollectorSize
	logging.CollectorVerbose = Config.CollectorVerbose
	httpClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs: _rootCAs,
				VerifyPeerCertificate: func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
					if len(verifiedChains) == 0 {
						return fmt.Errorf("no verified chains")
					}
					leaf := verifiedChains[0][0]
					crls := revoked.Load().(map[string]bool)
					if crls[leaf.SerialNumber.String()] {
						return fmt.Errorf("certificate revoked: %s", leaf.SerialNumber)
					}
					return nil
				},
			},
		},
	}
	logging.LogCollector = logging.NewCollector(
		Config.CollectorSize,
		Config.CollectorURL,
		Config.CollectorLogin,
		Config.CollectorPassword,
		httpClient)

	// start HTTP server for redirecting http requests to https end-point
	go func() {
		httpServer := &http.Server{
			Addr:    ":80", // HTTP on port 80
			Handler: http.HandlerFunc(redirectToHTTPS),
		}

		log.Println("HTTP to HTTPS redirect server is running on port 80...")
		err := httpServer.ListenAndServe()
		if err != nil {
			log.Println("Error starting HTTP server:", err)
		}
	}()

	// start our servers
	if useX509 || useX509middleware {
		if Config.CricURL != "" || Config.CricFile != "" {
			go cric.UpdateCricRecords("dn", Config.CricFile, Config.CricURL, Config.UpdateCricInterval, Config.CricVerbose)
		}
		if Config.X509MiddlewareServer || useX509middleware {
			x509ProxyMiddlewareServer()
		} else {
			x509ProxyServer()
		}
		return
	} else if scitokens {
		if Config.CricURL != "" || Config.CricFile != "" {
			go cric.UpdateCricRecords("dn", Config.CricFile, Config.CricURL, Config.UpdateCricInterval, Config.CricVerbose)
		}
		scitokensServer()
		return
	}
	if Config.CricURL != "" || Config.CricFile != "" {
		// Get CRIC records
		go cric.UpdateCricRecords("id", Config.CricFile, Config.CricURL, Config.UpdateCricInterval, Config.CricVerbose)
	}
	// Get AIM records
	go getIAMInfo()
	// start OAuth server
	oauthProxyServer()
}

