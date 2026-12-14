/* eslint-env node, mocha */
"use strict";

require("should");
var ssllabs = require("../lib/ssllabs.js");
var assert = require("node:assert/strict");
var { EventEmitter } = require("node:events");
var https = require("node:https");
var { Readable } = require("node:stream");
var { mock } = require("node:test");
var { promisify } = require("node:util");

describe("ssllabs", function () {

	var expectedRequests;
	var httpGet;

	beforeEach(function () {
		expectedRequests = [];
		httpGet = mock.method(https, "get", function (options, onResponse) {
			var requestUrl = new URL(options.path, options.protocol + "//" + options.hostname);
			var expected = expectedRequests.shift();
			assert.ok(expected, "Unexpected HTTPS request: " + requestUrl.href);
			assert.equal(requestUrl.origin, "https://api.ssllabs.com");
			assert.equal(requestUrl.pathname, "/api/v3/" + expected.endpoint);
			for (var [key, value] of Object.entries(expected.query)) {
				assert.equal(requestUrl.searchParams.get(key), value, "Query parameter: " + key);
			}

			var request = new EventEmitter();
			var body = typeof expected.body === "string" ? expected.body : JSON.stringify(expected.body);
			var response = Readable.from([Buffer.from(body)]);
			response.statusCode = 200;
			response.headers = {
				"x-current-assessments": "0",
				"x-max-assessments": "2"
			};
			response.once("end", function () {
				request.emit("close");
			});
			queueMicrotask(function () {
				onResponse(response);
			});
			return request;
		});
	});

	afterEach(function () {
		httpGet.mock.restore();
		assert.deepEqual(expectedRequests.map(function (request) {
			return request.endpoint;
		}), [], "Expected HTTPS requests were not made");
	});

	function respond(endpoint, query, body) {
		expectedRequests.push({ endpoint, query, body });
	}

	describe("analyze()", function () {

		it("should throw an error if startNew and fromCache are both true", function (done) {
			var options = {
				host: "www.ssllabs.com",
				startNew: true,
				fromCache: true
			};
			ssllabs.analyze(options, function (err) {

				(function(){ throw err; }).should.throw(/startNew/);
				done(!err);

			});
		});

		it("should throw an error if maxAge is specified but fromCache is not", function (done) {

			var options = {
				host: "www.ssllabs.com",
				maxAge: 24
			};
			ssllabs.analyze(options, function (err) {

				(function(){ throw err; }).should.throw(/maxAge/);
				done(!err);

			});

		});

		it("should throw an error if maxAge is specified but fromCache is false", function (done) {

			var options = {
				host: "www.ssllabs.com",
				fromCache: false,
				maxAge: 24
			};
			ssllabs.analyze(options, function (err) {

				(function(){ throw err; }).should.throw(/maxAge/);
				done(!err);

			});

		});


		it("should return an error for an invalid maxAge", async function () {
			var analyze = promisify(ssllabs.analyze);
			var options = { host: "example.com", fromCache: true };

			for (var maxAge of [NaN, -1, Infinity, "x"]) {
				options.maxAge = maxAge;
				await assert.rejects(analyze(options), /maxAge parameter must be a positive integer/);
			}
			for (var validMaxAge of [1, 17532]) {
				options.maxAge = validMaxAge;
				assert.doesNotThrow(function () {
					ssllabs.verifyOptions(options);
				});
			}
		});

		it("should return an error if all is not on, off, or done", async function () {
			await assert.rejects(promisify(ssllabs.analyze)({ host: "example.com", all: "all" }),
				/all parameter must be a on, off, or done/);
		});

	});

	describe("getEndpointData()", function () {

		it("should return an error if the host is not specified", function (done) {

			var options = {
				s: "127.0.0.1"
			};
			ssllabs.getEndpointData(options, function (err) {

				(function(){ throw err; }).should.throw("Host is required");
				done(!err);

			});

		});

		it("should return an error if the endpoint IP address is not specified", function (done) {

			var options = {
				host: "www.ssllabs.com",
			};
			ssllabs.getEndpointData(options, function (err) {

				(function(){ throw err; }).should.throw("Endpoint IP address is required");
				done(!err);

			});

		});

	});

	describe("getRootCertsRaw()", function () {

		it("should return an error if the trustStore is not a number", function (done) {

			var options = {
				trustStore: "a"
			};
			ssllabs.getRootCertsRaw(options, function (err) {

				(function(){ throw err; }).should.throw("trustStore parameter must be a number");
				done(!err);

			});

		});

		it("should return an error if the trustStore is not between 1 and 5, inclusive", function (done) {

			var options = {
				trustStore: 0
			};
			ssllabs.getRootCertsRaw(options, function (err) {

				(function(){ throw err; }).should.throw("trustStore parameter must be between 1 and 5, inclusive");
				done(!err);

			});

		});

	});

	describe("getRootCerts()", function () {

		it("should normalize every certificate line ending to LF", function (done) {

			var getRootCertsRaw = ssllabs.getRootCertsRaw;
			var rawCert = "# Test root\n-----BEGIN CERTIFICATE-----\n" +
				"AAAA\r\nBBBB\r\nCCCC\rDDDD\rEEEE\nFFFF\n-----END CERTIFICATE-----\n";
			var expected = "-----BEGIN CERTIFICATE-----\nAAAA\nBBBB\nCCCC\nDDDD\nEEEE\nFFFF\n-----END CERTIFICATE-----";

			ssllabs.getRootCertsRaw = function (options, callback) {
				callback(null, rawCert);
			};

			try {
				ssllabs.getRootCerts(function (err, certs) {
					if (err) return done(err);
					certs[0].name.should.equal("Test root");
					certs[0].certificate.should.equal(expected);
					done();
				});
			} finally {
				ssllabs.getRootCertsRaw = getRootCertsRaw;
			}

		});

	});

	describe("normalizeOptions()", function () {
		it("should accept string values and native values for options", function (done) {
			var options = {
				host: "www.ssllabs.com",
				s: "127.0.0.1",
				publish: "on",
				startNew: "on",
				fromCache: "on",
				maxAge: "24",
				all: "done",
				ignoreMismatch: "on"
			};
			ssllabs.normalizeOptions(options).should.eql({
				host: "www.ssllabs.com",
				s: "127.0.0.1",
				publish: true,
				startNew: true,
				fromCache: true,
				maxAge: 24,
				all: "done",
				ignoreMismatch: true
			});
			options = {
				host: "www.ssllabs.com",
				s: "127.0.0.1",
				publish: "off",
				startNew: "off",
				fromCache: "off",
				maxAge: "24",
				all: "done",
				ignoreMismatch: "off"
			};
			ssllabs.normalizeOptions(options).should.eql({
				host: "www.ssllabs.com",
				s: "127.0.0.1",
				publish: false,
				startNew: false,
				fromCache: false,
				maxAge: 24,
				all: "done",
				ignoreMismatch: false
			});
			options = {
				host: "www.ssllabs.com",
				s: "127.0.0.1",
				publish: "ON",
				startNew: "On",
				fromCache: "Off",
				maxAge: "24",
				all: true,
				ignoreMismatch: "off"
			};
			ssllabs.normalizeOptions(options).should.eql({
				host: "www.ssllabs.com",
				s: "127.0.0.1",
				publish: true,
				startNew: true,
				fromCache: false,
				maxAge: 24,
				all: "on",
				ignoreMismatch: false
			});
			done();
		});
	});

	describe("library", function () {
		var info = {
			criteriaVersion: "1",
			currentAssessments: 0,
			engineVersion: "1",
			maxAssessments: 2,
			messages: [],
			newAssessmentCoolOff: 1000
		};
		var certs = "# Example Root\n# Subject: CN=Example Root\n# Key Type: RSA\n# Key Length: 2048\n" +
			"# Not Before: 2020-01-01\n# Not After: 2030-01-01\n" +
			"-----BEGIN CERTIFICATE-----\nAAAA\nBBBB\n-----END CERTIFICATE-----\n";

		function readyAssessment(host) {
			return { host, status: "READY", endpoints: [{ grade: "A" }] };
		}

		it("should check SSL Labs availability", async function () {
			respond("info", {}, info);
			assert.deepEqual(await promisify(ssllabs.info)(), info);
		});

		it("should invoke an assessment", async function () {
			respond("analyze", { host: "example.com", startNew: "on", all: "done" }, { status: "DNS" });
			var host = await promisify(ssllabs.analyze)({ host: "example.com", startNew: true, all: "done" });
			assert.equal(host.status, "DNS");
		});

		it("should check assessment progress", async function () {
			respond("analyze", { host: "example.com", startNew: null, all: "done" }, { status: "IN_PROGRESS" });
			var host = await promisify(ssllabs.analyze)({ host: "example.com", all: "done" });
			assert.equal(host.status, "IN_PROGRESS");
		});

		it("should retrieve known status codes", async function () {
			var statusCodes = { statusDetails: { READY: "Ready" } };
			respond("getStatusCodes", {}, statusCodes);
			assert.deepEqual(await promisify(ssllabs.getStatusCodes)(), statusCodes);
		});

		it("should retrieve raw root certificates for the default trust store", async function () {
			respond("getRootCertsRaw", { trustStore: "1", raw: null }, certs);
			assert.equal(await promisify(ssllabs.getRootCertsRaw)(), certs);
		});

		it("should retrieve raw root certificates for the Windows trust store", async function () {
			var windowsCerts = "# Trust Store: Windows\n" + certs;
			respond("getRootCertsRaw", { trustStore: "5" }, windowsCerts);
			assert.equal(await promisify(ssllabs.getRootCertsRaw)({ trustStore: 5 }), windowsCerts);
		});

		it("should parse root certificate metadata and PEM", async function () {
			respond("getRootCertsRaw", { trustStore: "1" }, certs);
			var [cert] = await promisify(ssllabs.getRootCerts)();
			assert.deepEqual(cert, {
				name: "Example Root",
				subject: "CN=Example Root",
				keyType: "RSA",
				keyLength: 2048,
				notBefore: new Date("2020-01-01"),
				notAfter: new Date("2030-01-01"),
				certificate: "-----BEGIN CERTIFICATE-----\nAAAA\nBBBB\n-----END CERTIFICATE-----"
			});
		});

		it("should start an assessment and poll until it is ready", async function () {
			var host = "example.com";
			var delays = [];
			var timers = mock.method(global, "setTimeout", function (callback, delay) {
				delays.push(delay);
				return setImmediate(callback);
			});
			try {
				respond("info", {}, info);
				respond("analyze", { host, startNew: "on", maxAge: null }, { status: "DNS" });
				respond("analyze", { host, startNew: null }, { status: "IN_PROGRESS" });
				respond("analyze", { host, startNew: null }, readyAssessment(host));

				assert.deepEqual(await promisify(ssllabs.scan)({ host, startNew: true }), readyAssessment(host));
				assert.deepEqual(delays, [5000, 10000]);
			} finally {
				timers.mock.restore();
			}
		});

		it("should request details for the specified endpoint IP address", async function () {
			var endpoint = { ipAddress: "192.0.2.10", statusMessage: "Ready" };
			respond("getEndpointData", { host: "example.com", s: endpoint.ipAddress, fromCache: "off" }, endpoint);
			assert.deepEqual(await promisify(ssllabs.getEndpointData)({
				host: "example.com", s: endpoint.ipAddress
			}), endpoint);
		});

		for (const host of ["example.com", "例え.example"]) {
			it("should scan " + host + " using the hostname alone", async function () {
				respond("info", {}, info);
				respond("analyze", { host, fromCache: "on", maxAge: "24" }, readyAssessment(host));
				assert.deepEqual(await promisify(ssllabs.scan)(host), readyAssessment(host));
			});
		}

		it("should scan two hosts in parallel", async function () {
			var scan = promisify(ssllabs.scan);
			respond("info", {}, info);
			respond("info", {}, info);
			respond("analyze", { host: "first.example", startNew: "on" }, readyAssessment("first.example"));
			respond("analyze", { host: "second.example", fromCache: "on" }, readyAssessment("second.example"));

			var results = await Promise.all([
				scan({ host: "first.example", startNew: true }),
				scan("second.example")
			]);
			assert.deepEqual(results, [readyAssessment("first.example"), readyAssessment("second.example")]);
		});

	});

});
