import { useState } from 'react'
import { detectThreat } from '../services'

const initialFormData = {
  dur: 0.5,
  proto: 'tcp',
  service: 'http',
  state: 'FIN',

  spkts: 10,
  dpkts: 8,
  sbytes: 500,
  dbytes: 1000,
  rate: 20,

  sttl: 64,
  dttl: 64,
  sload: 1000,
  dload: 2000,
  sloss: 0,
  dloss: 0,
  sinpkt: 0.05,
  dinpkt: 0.06,
  sjit: 0.01,
  djit: 0.01,

  swin: 255,
  stcpb: 1000,
  dtcpb: 2000,
  dwin: 255,
  tcprtt: 0.1,
  synack: 0.05,
  ackdat: 0.05,

  smean: 50,
  dmean: 125,
  trans_depth: 0,
  response_body_len: 100,

  ct_srv_src: 2,
  ct_state_ttl: 1,
  ct_dst_ltm: 2,
  ct_src_dport_ltm: 2,
  ct_dst_sport_ltm: 2,
  ct_dst_src_ltm: 2,

  is_ftp_login: 0,
  ct_ftp_cmd: 0,
  ct_flw_http_mthd: 1,
  ct_src_ltm: 2,
  ct_srv_dst: 2,
  is_sm_ips_ports: 0,
}


function ThreatForm({ onResult }) {

  const [formData, setFormData] =
    useState(initialFormData)

  const [loading, setLoading] =
    useState(false)

  const [error, setError] =
    useState('')


  function handleChange(event) {

    const { name, value } = event.target

    const categoricalFields = [
      'proto',
      'service',
      'state',
    ]

    setFormData((current) => ({
      ...current,

      [name]: categoricalFields.includes(name)
        ? value
        : Number(value),
    }))
  }


  async function handleSubmit(event) {

    event.preventDefault()

    setLoading(true)
    setError('')
    onResult(null)

    try {

      const result =
        await detectThreat(formData)

      onResult(result)

    } catch (err) {

      setError(
        err.message ||
        'Unable to analyze network traffic.'
      )

    } finally {

      setLoading(false)

    }
  }


  function resetForm() {

    setFormData(initialFormData)
    setError('')
    onResult(null)

  }


  return (

    <div className="form-card">

      <div className="form-header">

        <h2>
          Network Traffic Analysis
        </h2>

        <p>
          Enter network traffic information
          to detect suspicious activity.
        </p>

      </div>


      <form onSubmit={handleSubmit}>

        {/* =========================
            Basic Connection
        ========================== */}

        <section className="form-section">

          <h3>Basic Connection</h3>

          <div className="form-grid">

            <div>
              <label>Duration</label>
              <input
                name="dur"
                type="number"
                step="any"
                value={formData.dur}
                onChange={handleChange}
              />
            </div>


            <div>
              <label>Protocol</label>
              <input
                name="proto"
                value={formData.proto}
                onChange={handleChange}
                required
              />
            </div>


            <div>
              <label>Service</label>
              <input
                name="service"
                value={formData.service}
                onChange={handleChange}
                required
              />
            </div>


            <div>
              <label>State</label>
              <input
                name="state"
                value={formData.state}
                onChange={handleChange}
                required
              />
            </div>

          </div>

        </section>


        {/* =========================
            Packet & Byte Information
        ========================== */}

        <section className="form-section">

          <h3>Packet & Byte Information</h3>

          <div className="form-grid">

            <div>
              <label>Source Packets</label>
              <input
                name="spkts"
                type="number"
                value={formData.spkts}
                onChange={handleChange}
              />
            </div>


            <div>
              <label>Destination Packets</label>
              <input
                name="dpkts"
                type="number"
                value={formData.dpkts}
                onChange={handleChange}
              />
            </div>


            <div>
              <label>Source Bytes</label>
              <input
                name="sbytes"
                type="number"
                value={formData.sbytes}
                onChange={handleChange}
              />
            </div>


            <div>
              <label>Destination Bytes</label>
              <input
                name="dbytes"
                type="number"
                value={formData.dbytes}
                onChange={handleChange}
              />
            </div>


            <div>
              <label>Rate</label>
              <input
                name="rate"
                type="number"
                step="any"
                value={formData.rate}
                onChange={handleChange}
              />
            </div>

          </div>

        </section>


        {/* =========================
            Traffic Metrics
        ========================== */}

        <section className="form-section">

          <h3>Traffic Metrics</h3>

          <div className="form-grid">

            <div>
              <label>Source TTL</label>
              <input
                name="sttl"
                type="number"
                value={formData.sttl}
                onChange={handleChange}
              />
            </div>


            <div>
              <label>Destination TTL</label>
              <input
                name="dttl"
                type="number"
                value={formData.dttl}
                onChange={handleChange}
              />
            </div>


            <div>
              <label>Source Load</label>
              <input
                name="sload"
                type="number"
                step="any"
                value={formData.sload}
                onChange={handleChange}
              />
            </div>


            <div>
              <label>Destination Load</label>
              <input
                name="dload"
                type="number"
                step="any"
                value={formData.dload}
                onChange={handleChange}
              />
            </div>


            <div>
              <label>Source Loss</label>
              <input
                name="sloss"
                type="number"
                value={formData.sloss}
                onChange={handleChange}
              />
            </div>


            <div>
              <label>Destination Loss</label>
              <input
                name="dloss"
                type="number"
                value={formData.dloss}
                onChange={handleChange}
              />
            </div>


            <div>
              <label>Source Inter-packet Time</label>
              <input
                name="sinpkt"
                type="number"
                step="any"
                value={formData.sinpkt}
                onChange={handleChange}
              />
            </div>


            <div>
              <label>Destination Inter-packet Time</label>
              <input
                name="dinpkt"
                type="number"
                step="any"
                value={formData.dinpkt}
                onChange={handleChange}
              />
            </div>


            <div>
              <label>Source Jitter</label>
              <input
                name="sjit"
                type="number"
                step="any"
                value={formData.sjit}
                onChange={handleChange}
              />
            </div>


            <div>
              <label>Destination Jitter</label>
              <input
                name="djit"
                type="number"
                step="any"
                value={formData.djit}
                onChange={handleChange}
              />
            </div>

          </div>

        </section>


        {/* =========================
            TCP Information
        ========================== */}

        <section className="form-section">

          <h3>TCP Information</h3>

          <div className="form-grid">

            <div>
              <label>Source Window</label>
              <input
                name="swin"
                type="number"
                value={formData.swin}
                onChange={handleChange}
              />
            </div>


            <div>
              <label>Source TCP Base</label>
              <input
                name="stcpb"
                type="number"
                value={formData.stcpb}
                onChange={handleChange}
              />
            </div>


            <div>
              <label>Destination TCP Base</label>
              <input
                name="dtcpb"
                type="number"
                value={formData.dtcpb}
                onChange={handleChange}
              />
            </div>


            <div>
              <label>Destination Window</label>
              <input
                name="dwin"
                type="number"
                value={formData.dwin}
                onChange={handleChange}
              />
            </div>


            <div>
              <label>TCP RTT</label>
              <input
                name="tcprtt"
                type="number"
                step="any"
                value={formData.tcprtt}
                onChange={handleChange}
              />
            </div>


            <div>
              <label>SYN-ACK</label>
              <input
                name="synack"
                type="number"
                step="any"
                value={formData.synack}
                onChange={handleChange}
              />
            </div>


            <div>
              <label>ACK Data</label>
              <input
                name="ackdat"
                type="number"
                step="any"
                value={formData.ackdat}
                onChange={handleChange}
              />
            </div>

          </div>

        </section>


        {/* =========================
            Application Information
        ========================== */}

        <section className="form-section">

          <h3>Application Information</h3>

          <div className="form-grid">

            <div>
              <label>Source Mean</label>
              <input
                name="smean"
                type="number"
                value={formData.smean}
                onChange={handleChange}
              />
            </div>


            <div>
              <label>Destination Mean</label>
              <input
                name="dmean"
                type="number"
                value={formData.dmean}
                onChange={handleChange}
              />
            </div>


            <div>
              <label>Transaction Depth</label>
              <input
                name="trans_depth"
                type="number"
                value={formData.trans_depth}
                onChange={handleChange}
              />
            </div>


            <div>
              <label>Response Body Length</label>
              <input
                name="response_body_len"
                type="number"
                value={formData.response_body_len}
                onChange={handleChange}
              />
            </div>

          </div>

        </section>


        {/* =========================
            Connection Statistics
        ========================== */}

        <section className="form-section">

          <h3>Connection Statistics</h3>

          <div className="form-grid">

            <div>
              <label>Service-Source Count</label>
              <input
                name="ct_srv_src"
                type="number"
                value={formData.ct_srv_src}
                onChange={handleChange}
              />
            </div>


            <div>
              <label>State-TTL Count</label>
              <input
                name="ct_state_ttl"
                type="number"
                value={formData.ct_state_ttl}
                onChange={handleChange}
              />
            </div>


            <div>
              <label>Destination LTM</label>
              <input
                name="ct_dst_ltm"
                type="number"
                value={formData.ct_dst_ltm}
                onChange={handleChange}
              />
            </div>


            <div>
              <label>Source-Destination Port LTM</label>
              <input
                name="ct_src_dport_ltm"
                type="number"
                value={formData.ct_src_dport_ltm}
                onChange={handleChange}
              />
            </div>


            <div>
              <label>Destination-Source Port LTM</label>
              <input
                name="ct_dst_sport_ltm"
                type="number"
                value={formData.ct_dst_sport_ltm}
                onChange={handleChange}
              />
            </div>


            <div>
              <label>Destination-Source LTM</label>
              <input
                name="ct_dst_src_ltm"
                type="number"
                value={formData.ct_dst_src_ltm}
                onChange={handleChange}
              />
            </div>


            <div>
              <label>Source LTM</label>
              <input
                name="ct_src_ltm"
                type="number"
                value={formData.ct_src_ltm}
                onChange={handleChange}
              />
            </div>


            <div>
              <label>Service-Destination Count</label>
              <input
                name="ct_srv_dst"
                type="number"
                value={formData.ct_srv_dst}
                onChange={handleChange}
              />
            </div>

          </div>

        </section>


        {/* =========================
            Security Indicators
        ========================== */}

        <section className="form-section">

          <h3>Security Indicators</h3>

          <div className="form-grid">

            <div>
              <label>FTP Login</label>

              <select
                name="is_ftp_login"
                value={formData.is_ftp_login}
                onChange={handleChange}
              >
                <option value={0}>No</option>
                <option value={1}>Yes</option>
              </select>

            </div>


            <div>
              <label>FTP Command Count</label>
              <input
                name="ct_ftp_cmd"
                type="number"
                value={formData.ct_ftp_cmd}
                onChange={handleChange}
              />
            </div>


            <div>
              <label>HTTP Method Count</label>
              <input
                name="ct_flw_http_mthd"
                type="number"
                value={formData.ct_flw_http_mthd}
                onChange={handleChange}
              />
            </div>


            <div>
              <label>Same IP/Port</label>

              <select
                name="is_sm_ips_ports"
                value={formData.is_sm_ips_ports}
                onChange={handleChange}
              >
                <option value={0}>No</option>
                <option value={1}>Yes</option>
              </select>

            </div>

          </div>

        </section>


        {/* =========================
            Buttons
        ========================== */}

        <div className="form-actions">

          <button
            type="submit"
            disabled={loading}
          >
            {loading
              ? 'Analyzing...'
              : 'Analyze Network Traffic'}
          </button>


          <button
            type="button"
            className="reset-button"
            onClick={resetForm}
            disabled={loading}
          >
            Reset
          </button>

        </div>

      </form>


      {error && (

        <div className="error">
          {error}
        </div>

      )}

    </div>
  )
}


export default ThreatForm
